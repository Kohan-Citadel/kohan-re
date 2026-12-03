"""Convert Kohan: Ahriman's Gift TGF replay films to JSON. Requires Python 3.10+."""

import argparse
from hashlib import sha256
import json
import math
from pathlib import Path
from struct import Struct
import sys


class TgfError(ValueError):
    """The film does not match the supported TGF layout."""


# Host frame-relay opcode layouts. Field order is significant.
OPCODES = (
    ("Move", "verified", "HANDLE TILE b2"),
    ("RetreatToPosition", "verified", "HANDLE RAW_PAIR"),
    ("RoutCompany", "inferred", "HANDLE"),
    ("GuardTile", "inferred", "HANDLE TILE"),
    ("Halt", "verified", "HANDLE"),
    ("DisbandCompany", "inferred", "HANDLE"),
    ("KillTarget", "inferred", "HANDLE HANDLE"),
    ("FoundNamedStructure", "inferred", "HANDLE str8 b1024 TILE"),
    ("TargetedWork", "inferred", "HANDLE HANDLE"),
    ("UpgradeMine", "verified", "HANDLE"),
    ("RepairStructure", "inferred", "HANDLE HANDLE"),
    ("BuildSettlementComponent", "inferred", "HANDLE b8 component"),
    ("CancelSettlementBuild", "verified", "HANDLE"),
    ("SellSettlementComponent", "verified", "HANDLE b8"),
    ("CommissionCompany", "inferred", "HANDLE b1024 b1024 b1024 b1024 b5 str8"),
    ("UpgradeSettlement", "inferred", "HANDLE"),
    ("AwakenHero", "verified", "b1024 b8"),
    ("SetCaptainEngagementLevel", "inferred", "b1024 b3"),
    ("RazeBuilding", "verified", "HANDLE"),
    ("TreatyOffer", "inferred", "b8 b8 b4 b4 b6 b2 raw32"),
    ("TreatyReply", "inferred", "raw32 b2"),
    ("TreatyCancel", "inferred", "raw32"),
    ("SetPlayerOpinions", "inferred", "b8 b401 b401 b401 b401 b401 b401 b401 b401"),
    ("SelectionSet", "inferred", "F2 b6 repeat_handles"),
    ("MoveWithFacing", "inferred", "F2 RAW_PAIR b2 b2 optional_facing b3"),
    ("MoveWithFacingNoMode", "inferred", "F2 RAW_PAIR b2 optional_facing"),
    ("AttackTarget", "inferred", "F2 HANDLE"),
    ("StopSelection", "verified", "F2"),
    ("SetSelectionMoveMode", "inferred", "F2 b7"),
    ("SetSelectionFacing", "inferred", "F2 b2 FACING_VECTOR"),
    ("SetCompanyMoveMode", "inferred", "HANDLE b7"),
    ("SetCompanyFacing", "inferred", "HANDLE FACING_VECTOR"),
    ("SetCompanyEngageMode", "inferred", "HANDLE b3"),
    ("UIEndMissionRequested", "verified", ""),
    ("PlayerResign", "verified", "b8"),
    ("ChatMessage", "verified", "str8 b10 TILE b8"),
    ("AttachCaptain", "inferred", "HANDLE b1024"),
    ("DetachCaptain", "inferred", "b1024 b2"),
    ("GiveStructureToPlayer", "inferred", "HANDLE b8 b8"),
    ("ChangePlayerName", "inferred", "b8 str8 b8"),
    ("UpgradeStructureToFortress", "inferred", "HANDLE b8"),
    ("CancelFortressUpgrade", "verified", "HANDLE b8"),
    ("AiPlayerRequest", "verified", "raw32 raw32 b8 b8 b10"),
    ("AiPlayerResponse", "verified", "str8 b8 b8 b2"),
)

FIXED_LAYOUTS = {
    "HANDLE": ("raw16",),
    "TILE": ("b320", "b320"),
    "RAW_PAIR": ("raw32", "raw32"),
    "F2": ("b8", "b11"),
    "FACING_VECTOR": ("b32",),
}

# Groups appear in this order on disk. Indexes identify words in the native settings structure.
SETTINGS_FIELDS = (
    (0, (0x01, 0x13, 0x08, 0x19, 0x1A, 0x09, 0x0A,
         0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x44, 0x45, 0x46, 0x47)),
    (14, (0x48, 0x17)),
    (2, (0x43,)),
    (4, (0x14, 0x15, 0x02, 0x00, 0x18)),
    (5, ("mapName",)),
    (6, (0x11, 0x16)),
    (7, (0x04,)),
    (9, (0x05,)),
    (11, (0x07,)),
    (12, (0x12,)),
    (13, (0x06,)),
)
MAP_FIELDS = Struct("<HHII8f4I")
MAP_NAMES = ("size", "climate", "seed", "placeFeatures", "water", "mountains",
             "grass", "rough", "forest", "jungle", "desert", "hills",
             "generateScenario", "mineDensity", "neutralCityDensity", "lairDensity")
UPGRADE_COUNTS = (3, 4, 3, 4, 3, 4, 3, 3)
END_TICK = 0x40000000


class ByteReader:
    def __init__(self, data, label):
        self.data = data
        self.label = label
        self.offset = 0

    def take(self, count):
        end = self.offset + count
        if end > len(self.data):
            raise TgfError(f"{self.label} byte {self.offset}: expected {count} bytes")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, count=4, *, signed=False):
        return int.from_bytes(self.take(count), "little", signed=signed)

    def tail(self):
        return self.data[self.offset:]

    def length(self):
        count = self.number(1)
        if count != 0xFF:
            return count
        count = self.number(2)
        if count == 0xFFFE:
            return None
        return self.number() if count == 0xFFFF else count

    def cstring(self):
        # The UTF-16 marker occurs only in the extended 16-bit form.
        count = self.length()
        if count is not None:
            return self.take(count).decode("latin-1")
        units = self.length()
        if units is None:
            raise TgfError(f"{self.label} byte {self.offset}: repeated UTF-16LE marker")
        try:
            return self.take(2 * units).decode("utf-16le")
        except UnicodeDecodeError as error:
            raise TgfError(f"{self.label} byte {self.offset}: invalid UTF-16LE") from error


def read_chunks(movie):
    if len(movie) < 12 or movie[:4] != b"FORM" or movie[8:12] != b"FILM":
        raise TgfError("expected a FORM/FILM container")
    form_size = int.from_bytes(movie[4:8], "big")
    container = []
    offset = 12
    # TGF films store the size after FILM. Use physical EOF as the chunk bound.
    if len(movie) not in (12 + form_size, 8 + form_size):
        raise TgfError("FORM byte count does not match the file length")
    main = {}
    while offset < len(movie):
        start = offset + 8
        if start > len(movie):
            raise TgfError(f"truncated chunk header at byte {offset}")
        tag = movie[offset:offset + 4].decode("latin-1")
        size = int.from_bytes(movie[offset + 4:start], "big")
        end = start + size
        next_offset = end + size % 2
        if next_offset > len(movie):
            raise TgfError(f"{tag} chunk at byte {offset} extends past the file")
        container.append({"tag": tag, "payloadOffset": start, "size": size})
        if tag in ("BHDR", "DATA"):
            if tag in main:
                raise TgfError(f"duplicate {tag} chunk")
            main[tag] = movie[start:end]
        offset = next_offset
    if "BHDR" not in main or "DATA" not in main:
        raise TgfError("both BHDR and DATA chunks are required")
    return {"formSize": form_size, "chunks": container}, main


def read_header(data):
    reader = ByteReader(data, "BHDR")
    film_version, settings_version = reader.number(), reader.number()
    if not 1 <= film_version <= 5 or not 0 <= settings_version <= 14:
        raise TgfError(f"unsupported BHDR versions {film_version}/{settings_version}")

    players = []
    for slot in range(8):
        player = {"slot": slot, "saiProfile": reader.cstring(),
                  "participation": reader.number(signed=True)}
        for minimum, key in ((1, "faction"), (3, "team"), (8, "reserved")):
            if settings_version >= minimum:
                player[key] = reader.number(signed=True)
        players.append(player)

    settings = {}
    map_name = None
    for minimum, group in SETTINGS_FIELDS:
        if settings_version < minimum:
            continue
        for index in group:
            if index == "mapName":
                map_name = reader.cstring()
            else:
                settings[f"0x{index:02X}"] = reader.number(1 if index == 0x0A else 4)

    raw_map = reader.take(MAP_FIELDS.size)
    map_settings = dict(zip(MAP_NAMES, MAP_FIELDS.unpack(raw_map), strict=True))
    for name, value in map_settings.items():
        if isinstance(value, float) and not math.isfinite(value):
            map_settings[name] = None

    for player in players:
        player["name"] = reader.cstring()
        if film_version >= 4:
            player["heroName"] = reader.cstring()

    header = {"filmFormatVersion": film_version, "missionSettingsVersion": settings_version,
              "players": players, "settingsWords": settings, "mapName": map_name,
              "mapSettings": map_settings, "mapSettingsHex": raw_map.hex()}
    if film_version >= 2:
        header["campaign"] = reader.cstring()
        header["mission"] = reader.cstring()
    if film_version >= 3:
        header["gameVersion"] = reader.take(reader.number()).decode("latin-1")
    if film_version >= 5:
        header["dataChecksum"] = reader.number()
        count = reader.number()
        if count > (len(data) - reader.offset) // 2:
            raise TgfError("BHDR mod count exceeds the available bytes")
        mods = []
        for _ in range(count):
            archive, version = reader.cstring(), reader.cstring()
            if not archive:
                raise TgfError("empty BHDR mod archive name")
            mods.append({"archive": archive, "version": version})
        header["requiredMods"] = mods

    if len(reader.tail()) > 3 or any(reader.tail()):
        raise TgfError(f"unexpected BHDR trailing bytes at byte {reader.offset}")
    return header


class BitReader:
    def __init__(self, payload, limit):
        self.payload = payload
        self.limit = limit
        self.offset = 0

    def raw(self, width):
        end = self.offset + width
        if end > self.limit:
            raise TgfError(f"truncated command field at bit {self.offset}")
        start_byte = self.offset // 8
        shift = self.offset % 8
        value = int.from_bytes(self.payload[start_byte:(end + 7) // 8], "little")
        self.offset = end
        return (value >> shift) & ((1 << width) - 1)

    def bounded(self, states):
        value = self.raw((states - 1).bit_length())
        if value >= states:
            raise TgfError(f"value {value} outside 0..{states - 1} at bit {self.offset}")
        return value

    def field(self, kind, previous):
        if kind in FIXED_LAYOUTS:
            return [self.field(part, None) for part in FIXED_LAYOUTS[kind]]
        if kind == "str8":
            length = self.raw(8)
            return bytes(self.raw(8) for _ in range(length)).decode("latin-1")
        if kind == "component":
            return self.bounded(UPGRADE_COUNTS[previous] + 1)
        if kind == "repeat_handles":
            return [self.raw(16) for _ in range(previous + 1)]
        if kind == "optional_facing":
            return self.field("FACING_VECTOR", None) if previous else None
        if kind.startswith("raw"):
            return self.raw(int(kind[3:]))
        return self.bounded(int(kind[1:]))


def read_commands(payload):
    if payload == b"\xA0":
        return 0, []
    stored_bits = 8 * len(payload)
    if stored_bits < 10:
        raise TgfError("command payload is too short for its bit trailer")
    residue = (5 - (payload[-1] >> 5)) % 8
    min_bits = stored_bits - 10
    logical_bits = min_bits + (residue - min_bits) % 8
    trailer = BitReader(payload, stored_bits - 3)
    trailer.offset = logical_bits
    if trailer.raw(stored_bits - 3 - logical_bits):
        raise TgfError("nonzero command padding bits")

    reader = BitReader(payload, logical_bits)
    commands = []
    while reader.offset < logical_bits:
        start = reader.offset
        opcode = reader.bounded(len(OPCODES))
        name, confidence, layout = OPCODES[opcode]
        fields = []
        for kind in layout.split():
            fields.append(reader.field(kind, fields[-1] if fields else None))
        commands.append({"opcode": opcode, "name": name, "nameConfidence": confidence,
                         "startBit": start, "endBit": reader.offset, "fields": fields})
    return logical_bits, commands


def read_records(data, summary_only):
    reader = ByteReader(data, "DATA")
    records = []
    record_count = command_count = empty_count = 0
    first_tick = last_tick = None
    while True:
        offset = reader.offset
        tick = reader.number()
        if tick == END_TICK:
            if len(reader.tail()) > 3 or any(reader.tail()):
                raise TgfError(f"DATA byte {offset}: invalid end padding")
            break
        if tick > END_TICK or (last_tick is not None and tick < last_tick):
            raise TgfError(f"DATA byte {offset}: invalid or decreasing tick {tick}")
        length = reader.number()
        if not 1 <= length <= 65535:
            raise TgfError(f"DATA byte {offset}: invalid payload length {length}")
        payload = reader.take(length)
        sync = reader.number()
        if sync > 0xFFFF:
            raise TgfError(f"DATA byte {offset}: nonzero upper sync bits")
        try:
            logical_bits, commands = read_commands(payload)
        except TgfError as error:
            raise TgfError(f"DATA byte {offset}, tick {tick}: {error}") from error

        if record_count == 0:
            first_tick = tick
        record_count += 1
        last_tick = tick
        command_count += len(commands)
        empty_count += payload == b"\xA0"
        if not summary_only:
            records.append({"dataOffset": offset, "tick": tick, "sync": sync,
                            "payloadHex": payload.hex(), "logicalBits": logical_bits,
                            "commands": commands})

    summary = {"recordCount": record_count, "commandCount": command_count,
               "emptyTickCount": empty_count, "firstTick": first_tick,
               "lastTick": last_tick, "endMarkerOffset": offset,
               "dataPaddingBytes": len(reader.tail())}
    return summary, records


def convert(movie, *, summary_only=False):
    container, main = read_chunks(movie)
    header = read_header(main["BHDR"])
    summary, records = read_records(main["DATA"], summary_only)
    result = {"schemaVersion": 1, "sourceSha256": sha256(movie).hexdigest(),
              "container": container, "header": header, "summary": summary}
    if not summary_only:
        result["records"] = records
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=("Command fields appear in wire order. Nested arrays represent composites or "
                "repeated handles. Eight-bit text is mapped byte-for-byte with Latin-1. "
                "Unknown chunks are listed by offset and length."))
    parser.add_argument("film", type=Path, help="input .TGF film")
    parser.add_argument("-o", "--output", type=Path, help="new output file (default: stdout)")
    parser.add_argument("--summary", action="store_true",
                        help="validate all records and emit only the header, chunks, and counts")
    args = parser.parse_args(argv)
    try:
        encoded = json.dumps(convert(args.film.read_bytes(), summary_only=args.summary),
                             separators=(",", ":"), allow_nan=False) + "\n"
        if args.output is None:
            sys.stdout.write(encoded)
        else:
            with args.output.open("x", encoding="utf-8", newline="\n") as output:
                try:
                    output.write(encoded)
                    output.flush()
                except OSError:
                    output.close()
                    args.output.unlink(missing_ok=True)
                    raise
    except (OSError, TgfError) as error:
        print(f"tgf_to_json: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

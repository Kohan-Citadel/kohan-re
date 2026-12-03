# Kohan TGF replay format

Kohan: Ahriman's Gift stores recorded games as TGF films. This reference describes the file container, the versioned film header, and the bit-packed orders stored in each replay record.

## TGF to JSON converter

[`tgf_to_json.py`](../tgf_to_json.py) runs offline with Python 3.10+ and its standard library.

```text
python tgf_to_json.py match.TGF -o match.json
python tgf_to_json.py match.TGF --summary
```

The full export includes the parsed header, chunk offsets, record ticks, stored sync values, raw command payload bytes, and decoded command fields in wire order. Summary mode validates the full stream and emits the header, chunk list, and counts. Unknown chunks appear in the chunk list with their offsets and sizes.

The Python converter matched the C++ reference on 13 files (12 distinct SHA-256 values), comprising 93,131 records and 33,052 commands. The comparison covered stored sync values, logical bit lengths, command boundaries, and field values. The converter also matched 132 generated cases covering minimum, maximum, and representative values for all 44 opcodes. Counts are across all 13 inputs.

## Container and headers

**Verified.** The file begins with `FORM`, a big-endian 32-bit FORM size, and the FourCC `FILM`. Each chunk has a FourCC and a big-endian 32-bit byte count. Advance to the next chunk at an even byte offset. In the four samples below, the FORM size equals the number of bytes after the `FILM` FourCC. The chunks end at absolute offset `12 + formSize`, which equals the file length. Applying the usual IFF `8 + formSize` limit to these files clips four bytes from the final `HEDR` chunk. Also bound each chunk against the actual file length.

The four samples all contain `BHDR`, `DATA`, and `HEDR` in that order. The River of Ash sample also contains `HROS` and `TECH` before `BHDR`. Read the initial header from `BHDR` and start reading replay records at byte zero of `DATA`. Walk the chunk headers to find them.

`BHDR` starts with `u32le filmFormatVersion` and `u32le missionSettingsVersion`. The versioned settings include eight player slot records, a settings block, and a 60-byte random-map settings block. Each slot starts with an SAI/profile string, followed by an i32 participation value. Faction is present in settings version 1+, team in 3+, and the fourth slot word in 8+. Mission Settings controls the wire order of the remaining settings.

After Mission Settings come eight display-name strings with an additional hero-name string per slot in film format 4+. Film format 2+ adds campaign and mission strings. Format 3+ adds the game-version bytes with a `u32le` byte length. Format 5+ adds a `u32le` game-data checksum, a `u32le` mod count, and that many archive/version string pairs. There can be up to three zero bytes at the end of `BHDR`.

Most strings here use the game's cString length encoding. Read a one-byte length. For `FF`, read a little-endian 16-bit length. In this extended form, `FFFF` extends the length again to a little-endian 32-bit length and `FFFE` signals UTF-16LE. For UTF-16LE, read another length prefix and treat that length as a count of 16-bit code units. The opcode string encoding below is a different field layout.

<details>
<summary>Mission Settings byte order</summary>

Use the following groups in the row order shown. Here `v` is the Mission Settings version. `wXX` names a native settings word by its hexadecimal index, independently of its byte offset in the file. Each word consumes a `u32le` unless the row gives another type.

| Condition | Fields in wire order |
| --- | --- |
| All supported versions | `w01, w13, w08, w19, w1A, w09, u8 w0A, w0B..w10, w44..w47` |
| `v >= 14` | `w48, w17` |
| `v >= 2` | `w43` |
| `v >= 4` | `w14, w15, w02, w00, w18` |
| `v >= 5` | cString map name |
| `v >= 6` | `w11, w16` |
| `v >= 7` | `w04` |
| `v >= 9` | `w05` |
| `v >= 11` | `w07` |
| `v >= 12` | `w12` |
| `v >= 13` | `w06` |
| All supported versions | 60-byte map settings block |

The map block contains `u16le size` and `u16le climate` at offsets 0 and 2. At offsets 4 and 8 it contains `u32le seed` and `u32le placeFeatures`. Water and mountains are little-endian float32 at 12 and 16. Six float32 terrain weights start at 20 in the order grass, rough, forest, jungle, desert, hills. Four `u32le` values at 44, 48, 52, and 56 give generateScenario, mine density, neutral city density, and lair density.

The reader implements film format versions 1-5 and settings versions 0-14. The four reproduction files below all exercise version 5/14. The other version branches follow the retained Steam 1.6.3 loader analysis, which is a separate evidence source. The exact semantics of unnamed native words remain unknown.

</details>

**Unknown.** The detailed purpose and field layout of `HEDR` and the optional chunks remain unverified.

## DATA records

**Verified.** `DATA` starts directly with the first record. Record fields are little-endian.

```text
u32 tick
u32 payloadByteCount
byte[payloadByteCount] packedCommands
u32 sync                       # low 16 bits contain the tick digest
... repeat in file order ...
u32 0x40000000                 # end marker, in place of the next tick
0 to 3 zero bytes              # padding inside the DATA chunk
```

A one-byte payload of `A0` records a tick with zero commands. For example, Super1 starts at absolute offset `0x268` with the following record. It decodes to tick `1`, payload size `1`, and sync `0xFF31`.

```text
01 00 00 00   01 00 00 00   A0   31 FF 00 00
```

Keep file order when ticks repeat. The strict reader rejects out-of-bounds payloads, decreasing ticks, nonzero upper sync bits, and a missing end marker. The digest can be read directly from the file. Recomputing it requires simulation state for the appropriate game build and data.

## Packed command payloads

**Verified for the physical layouts below.** Read bits least-significant bit first within each byte and each field. Commands are contiguous. The first six bits of each command encode the opcode, in the range 0 to 43. Continue to the logical end of the payload.

Let `B` be the logical bit count and `N` be the number of stored bytes. The writer uses `N = (B + 10) // 8`. In the final byte the high three bits encode `(5 - B) mod 8`. Recover `B` as the unique integer in `[8*N - 10, 8*N - 3]` that satisfies that residue. Bits between the logical end and the three-bit trailer are zero padding. Handle the `A0` empty tick before decoding nonempty payloads.

- `rawN` reads N bits. `bN` reads `ceil(log2(N))` bits and admits values `0..N-1`.
- `HANDLE` is `raw16`, a recorded object slot. It resolves against the live object table at the time the order is processed. Object creation order and slot reuse affect that lookup.
- `TILE` is `b320, b320`. `RAW_PAIR` is `raw32, raw32`. `F2` is `b8, b11`. `FACING_VECTOR` is `b32`.
- `STRING` reads an 8-bit byte count and that many 8-bit values at the current bit position.
- `previous` refers to the preceding decoded scalar in the command. For opcode 11, the component option counts by slot are `[3, 4, 3, 4, 3, 4, 3, 3]`. The next field admits that slot's option count plus one states.

<details>
<summary>Command layouts for opcodes 0 to 43</summary>

The confidence column describes how each command name was established. Verified names are directly supported by the evidence. Inferred names are based on how the engine handles the command. The layout gives the fields after the six-bit opcode.

| Opcode | Command | Name confidence | Wire fields |
| ---: | --- | --- | --- |
| 0 | Move | Verified | `HANDLE, TILE, b2` |
| 1 | RetreatToPosition | Verified | `HANDLE, RAW_PAIR` |
| 2 | RoutCompany | Inferred | `HANDLE` |
| 3 | GuardTile | Inferred | `HANDLE, TILE` |
| 4 | Halt | Verified | `HANDLE` |
| 5 | DisbandCompany | Inferred | `HANDLE` |
| 6 | KillTarget | Inferred | `HANDLE, HANDLE` |
| 7 | FoundNamedStructure | Inferred | `HANDLE, STRING(raw8 length + length*raw8), b1024, TILE` |
| 8 | TargetedWork | Inferred | `HANDLE, HANDLE` |
| 9 | UpgradeMine | Verified | `HANDLE` |
| 10 | RepairStructure | Inferred | `HANDLE, HANDLE` |
| 11 | BuildSettlementComponent | Inferred | `HANDLE, b8, bRuntime(componentUpgradeCount[previous]+1)` |
| 12 | CancelSettlementBuild | Verified | `HANDLE` |
| 13 | SellSettlementComponent | Verified | `HANDLE, b8` |
| 14 | CommissionCompany | Inferred | `HANDLE, b1024, b1024, b1024, b1024, b5, STRING(raw8 length + length*raw8)` |
| 15 | UpgradeSettlement | Inferred | `HANDLE` |
| 16 | AwakenHero | Verified | `b1024, b8` |
| 17 | SetCaptainEngagementLevel | Inferred | `b1024, b3` |
| 18 | RazeBuilding | Verified | `HANDLE` |
| 19 | TreatyOffer | Inferred | `b8, b8, b4, b4, b6, b2, raw32` |
| 20 | TreatyReply | Inferred | `raw32, b2` |
| 21 | TreatyCancel | Inferred | `raw32` |
| 22 | SetPlayerOpinions | Inferred | `b8, b401, b401, b401, b401, b401, b401, b401, b401` |
| 23 | SelectionSet | Inferred | `F2, b6, (previous+1)*HANDLE` |
| 24 | MoveWithFacing | Inferred | `F2, RAW_PAIR, b2, b2, [previous!=0:FACING_VECTOR], b3` |
| 25 | MoveWithFacingNoMode | Inferred | `F2, RAW_PAIR, b2, [previous!=0:FACING_VECTOR]` |
| 26 | AttackTarget | Inferred | `F2, HANDLE` |
| 27 | StopSelection | Verified | `F2` |
| 28 | SetSelectionMoveMode | Inferred | `F2, b7` |
| 29 | SetSelectionFacing | Inferred | `F2, b2, FACING_VECTOR` |
| 30 | SetCompanyMoveMode | Inferred | `HANDLE, b7` |
| 31 | SetCompanyFacing | Inferred | `HANDLE, FACING_VECTOR` |
| 32 | SetCompanyEngageMode | Inferred | `HANDLE, b3` |
| 33 | UIEndMissionRequested | Verified | `<no payload>` |
| 34 | PlayerResign | Verified | `b8` |
| 35 | ChatMessage | Verified | `STRING(raw8 length + length*raw8), b10, TILE, b8` |
| 36 | AttachCaptain | Inferred | `HANDLE, b1024` |
| 37 | DetachCaptain | Inferred | `b1024, b2` |
| 38 | GiveStructureToPlayer | Inferred | `HANDLE, b8, b8` |
| 39 | ChangePlayerName | Inferred | `b8, STRING(raw8 length + length*raw8), b8` |
| 40 | UpgradeStructureToFortress | Inferred | `HANDLE, b8` |
| 41 | CancelFortressUpgrade | Verified | `HANDLE, b8` |
| 42 | AiPlayerRequest | Verified | `raw32, raw32, b8, b8, b10` |
| 43 | AiPlayerResponse | Verified | `STRING(raw8 length + length*raw8), b8, b8, b2` |

</details>

## Reproduction results

**Verified with the V3 reader compiled from source and run offline on these four files.** Each sample had film format 5 and settings version 14. The reader reached the DATA end marker, with zero command decode failures and zero leftover nonpadding bits.

| Sample | Game version recorded in BHDR | Records including empty ticks | Commands | First tick payload bytes | First sync |
| --- | --- | ---: | ---: | ---: | --- |
| Super1 | 1.3.7AG with PatchMP 0.2.0.2 | 29,884 | 17,965 | 1 | `0xFF31` |
| ForClua | 1.5.26 | 485 | 140 | 61 | `0x694E` |
| River of Ash | Steam 1.6.3-AG | 345 | 68 | 83 | `0xEFE4` |
| Super2 | Steam 1.6.3-AG | 13,323 | 2,830 | 1 | `0x5D75` |

The command decoder's existing regression tests also passed for all 44 opcodes with minimum, maximum, and representative cases. The existing header/framing tests passed. The checks cover file decoding. Reproducing a game's simulation requires the matching engine behavior, game data, and mods.

<details>
<summary>Sample SHA-256 values</summary>

- Super1 `2712b36a77c1b001c4f893a76027f8c00f57b5c67954b4ff0f325743a692d094`
- ForClua `de99de26aa73e14b634351f551484c49a741bb3dd3c310d58ec72303c991439b`
- River of Ash `7ae4982cc62c302128b2cb3a7110fcf8598b5c1a372eb641f8a86eac520a50c9`
- Super2 `028c93be926935b1b7995e1fc0d4bb3279b7d7db4323df9657c47a56e5d9cf33`

</details>

"""Closed, offline validation of the pinned .55 two-column emitted bytes."""
from datetime import date, datetime
import hashlib
import re
import struct
import zlib

from prepare_edu_form_kinds import HEADERS, MAX_XLSX


# Observed from the unchanged .55 pinned ExcelJS 4.4.0 streaming writer.
# The only variable OPC parts are the numeric-free literal sheet and the
# two writer timestamps in core.xml. Other types, styles, relationships,
# and workbook flags must be byte-identical to the approved writer profile.
MEMBERS = (
    'xl/theme/theme1.xml', '_rels/.rels', 'xl/worksheets/sheet1.xml', '[Content_Types].xml',
    'docProps/app.xml', 'docProps/core.xml', 'xl/styles.xml', 'xl/_rels/workbook.xml.rels', 'xl/workbook.xml',
)
STATIC = {
    'xl/theme/theme1.xml': 'f857ef82e4c0e273a16e5efcf5cb12ff7a9943851cbdbd992cd2722616b271ed',
    '_rels/.rels': '1285b20099c64699001f9d90ea040ca1c177fa99bc3ae8a841128874820f01a4',
    '[Content_Types].xml': '55453c17021789f3b7837be30c8328740a1af77cf99f6ac5f9b4ee9a3c6724c5',
    'docProps/app.xml': '362423184b74a24cb952dc86dcd46a068fa15ef44bc2ef991afeba193f382e6f',
    'xl/styles.xml': '89b5444299bc1e9997788b03de0c4cab3c3b3cacf657ccd58994b3cf7f92dc10',
    'xl/_rels/workbook.xml.rels': 'a4b09e18a90eb4a99a07c8c170cb520fd1bb0bcb0c4fcf785aea59e039ee4d9b',
    'xl/workbook.xml': 'c5f9c183deda2b796cc8ae59fcfdd70127712ea18c84824ed0326466a5fe51cd',
}
SHEET = 'xl/worksheets/sheet1.xml'
CORE = 'docProps/core.xml'
NORMAL_CORE = '7542fb729db20e98f449bae946a76e684c7af9da2634899febeddd60fa905f5a'
ISO_BYTES = rb'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'
CORE_STAMP = re.compile(
    rb'(<dcterms:(created|modified) xsi:type="dcterms:W3CDTF">)(' + ISO_BYTES + rb')(</dcterms:\2>)')
SHEET_TOP = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    ' xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" mc:Ignorable="x14ac"'
    ' xmlns:x14ac="http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac">'
    '<sheetFormatPr defaultRowHeight="20" outlineLevelRow="0" outlineLevelCol="0"'
    ' x14ac:dyDescent="55" customHeight="1"/><sheetData>'
)
SHEET_END = (
    '</sheetData><pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>'
    '<pageSetup orientation="portrait" horizontalDpi="4294967295" verticalDpi="4294967295"'
    ' scale="100" fitToWidth="1" fitToHeight="1"/></worksheet>'
)
ESCAPES = str.maketrans({'&': '&amp;', '<': '&lt;', '>': '&gt;', chr(34): '&quot;', chr(39): '&apos;'})
END = struct.Struct('<4s4H2IH')
CENTRAL = struct.Struct('<4s6H3I5H2I')
LOCAL = struct.Struct('<4s5H3I2H')
DESCRIPTOR = struct.Struct('<4sIII')
# Even 24 two-column rows with worst-case six-byte XML escapes at the
# preparer's 255-character field limit fit, without relaxing total ZIP bounds.
MAX_MEMBER = 96 * 1024
PROFILE = 'xlsx_writer_profile_mismatch'
LITERALS = 'xlsx_literals_differ_from_csv'


class Invalid(ValueError):
    pass


def require(ok, why=PROFILE):
    if not ok:
        raise Invalid(why)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def expected_sheet(rows):
    # The caller has already checked the exact .55 CSV grammar and literal
    # values, including no reserved Excel escapes, controls or unsafe prefixes.
    body = [SHEET_TOP]
    for number, pair in enumerate((HEADERS, *rows), 1):
        style = ' s="1"' if number == 1 else ''
        row_style = style + ' customFormat="1"' if number == 1 else ''
        body.append(f'<row r="{number}" spans="1:2"{row_style} x14ac:dyDescent="0.25">')
        for col, text in zip('AB', pair, strict=True):
            body.append(f'<c r="{col}{number}"{style} t="str"><v>{text.translate(ESCAPES)}</v></c>')
        body.append('</row>')
    body.append(SHEET_END)
    return ''.join(body).encode('utf-8')


def dos_stamp(clock, day):
    date(1980 + (day >> 9), (day >> 5) & 15, day & 31)
    return (clock >> 11) < 24 and ((clock >> 5) & 63) < 60 and (clock & 31) < 30


def unpack(blob):
    """Admit precisely the known streaming ZIP, not generic Office files.

    Validate local and central headers together, data-descriptor signatures,
    raw Deflate boundaries, CRC and exact full-file accounting. This avoids
    accepting a harmless central view alongside a different local ZIP view.
    There is no prefix, trailer, alternate hidden member, ZIP64, extraction,
    active metadata or unbounded XML parsing.
    """
    require(type(blob) is bytes and END.size < len(blob) <= MAX_XLSX)
    try:
        marker, disk, start_disk, disk_entries, entries, central_size, central_at, comment = END.unpack_from(
            blob, len(blob) - END.size)
        total_central = sum(CENTRAL.size + len(name) for name in MEMBERS)
        require(marker == b'PK\x05\x06' and disk == start_disk == comment == 0
                and disk_entries == entries == len(MEMBERS) and central_size == total_central
                and 0 < central_at and central_at + central_size + END.size == len(blob))
        local_at, directory_at, total = 0, central_at, 0
        parts = {}
        for name in MEMBERS:
            name_bytes = name.encode('ascii')
            header = CENTRAL.unpack_from(blob, directory_at)
            (signature, made, version, flags, method, clock, day, checksum, compressed, length,
             name_size, extra, note, member_disk, internal, external, offset) = header
            require(signature == b'PK\x01\x02' and (made, version, flags, method) == (813, 20, 8, 8)
                    and (extra, note, member_disk, internal, external) == (0, 0, 0, 0, 2175008800)
                    and offset == local_at and name_size == len(name_bytes) and dos_stamp(clock, day)
                    and 0 < compressed <= MAX_XLSX and 0 < length <= MAX_MEMBER)
            directory_at += CENTRAL.size
            require(blob[directory_at:directory_at + name_size] == name_bytes)
            directory_at += name_size
            require(LOCAL.unpack_from(blob, local_at) ==
                    (b'PK\x03\x04', version, flags, method, clock, day, 0, 0, 0, name_size, 0))
            member_at = local_at + LOCAL.size
            require(blob[member_at:member_at + name_size] == name_bytes)
            first = member_at + name_size
            end = first + compressed
            local_at = end + DESCRIPTOR.size
            total += length
            require(local_at <= central_at and total <= 2 * MAX_XLSX)
            require(DESCRIPTOR.unpack_from(blob, end) == (b'PK\x07\x08', checksum, compressed, length))
            inflater = zlib.decompressobj(-15)
            contents = inflater.decompress(blob[first:end], length + 1)
            require(len(contents) == length and inflater.eof and not inflater.unused_data
                    and not inflater.unconsumed_tail and zlib.crc32(contents) == checksum)
            parts[name] = contents
        require(local_at == central_at and directory_at == len(blob) - END.size)
        return parts
    except (ValueError, struct.error, zlib.error):
        raise Invalid(PROFILE) from None


def validate(blob, rows):
    parts = unpack(blob)
    require(all(sha(parts[name]) == expected for name, expected in STATIC.items()))
    times = []

    def replaced(match):
        datetime.fromisoformat(match[3][:-1].decode('ascii') + '+00:00')
        times.append(match[2])
        return match[1] + b'2000-01-01T00:00:00Z' + match[4]

    try:
        normalized = CORE_STAMP.sub(replaced, parts[CORE])
    except ValueError:
        raise Invalid(PROFILE) from None
    require(times == [b'created', b'modified'] and sha(normalized) == NORMAL_CORE)
    require(parts[SHEET] == expected_sheet(rows), LITERALS)

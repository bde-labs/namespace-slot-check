"""Offline checks for synthetic storage constants."""
import hashlib
import json
import re
import sys
from pathlib import Path

MASK = (1 << 64) - 1
MOD = 1 << 256
ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
RC = (0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8a, 0x88, 0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008)
KNOWN = {'eip1967.proxy.implementation', 'eip1967.proxy.beacon', 'eip1967.proxy.admin'}


def keccak256(data: bytes) -> bytes:
    padded = bytearray(data)
    padded.append(1)
    padded.extend(b'\0' * ((-len(padded)) % 136))
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), 136):
        block = padded[offset:offset + 136]
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(block[i * 8:i * 8 + 8], 'little')
        for rc in RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            for x in range(5):
                v = c[(x + 1) % 5]
                d = c[(x - 1) % 5] ^ (((v << 1) | (v >> 63)) & MASK)
                for y in range(5):
                    a[x][y] ^= d
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    n = ROT[x][y]
                    v = a[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((v << n) | (v >> (64 - n))) & MASK
            for x in range(5):
                for y in range(5):
                    a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
            a[0][0] ^= rc
    return b''.join(a[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))


def verify_keccak_self_test(keccak_fn=keccak256):
    try:
        empty = keccak_fn(b'').hex()
        return (empty == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
                and keccak_fn(b'abc').hex() == '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
                and hashlib.sha3_256(b'').hexdigest() == 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a'
                and hashlib.sha3_256(b'').hexdigest() != empty)
    except Exception:
        return False


class ManifestError(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError('duplicate key')
        result[key] = value
    return result


def _constant(value):
    raise ManifestError('non-finite number')


def _keys(obj, required, optional=frozenset()):
    if not isinstance(obj, dict) or not required <= obj.keys() or obj.keys() - required - optional:
        raise ManifestError('invalid object keys')


def _safe_name(value):
    return isinstance(value, str) and bool(value.strip()) and not any(ord(c) < 32 or ord(c) == 127 or c in '\u0085\u2028\u2029' for c in value)


def _utf8_string(value):
    if not isinstance(value, str):
        return False
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _hex(value, width):
    if not isinstance(value, str) or re.fullmatch(r'0x[0-9a-fA-F]{' + width + r'}', value) is None:
        raise ManifestError('invalid hex value')
    return '0x' + format(int(value, 16), '064x')


def parse_manifest_text(text):
    if text.startswith('\ufeff'):
        raise ManifestError('BOM is not allowed')
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, RecursionError) as exc:
        raise ManifestError('invalid JSON') from exc
    _keys(obj, {'contract', 'erc1967', 'namespaces'}, {'layout_at'})
    if not _utf8_string(obj['contract']) or not _safe_name(obj['contract']) or not isinstance(obj['erc1967'], list) or not isinstance(obj['namespaces'], list):
        raise ManifestError('invalid manifest fields')
    for entry in obj['erc1967']:
        _keys(entry, {'label', 'stated'})
        if not _utf8_string(entry['label']) or not _safe_name(entry['label']):
            raise ManifestError('invalid label')
        entry['stated'] = _hex(entry['stated'], '64')
    for entry in obj['namespaces']:
        _keys(entry, {'id', 'stated', 'annotation'})
        if not _utf8_string(entry['id']) or not _utf8_string(entry['annotation']):
            raise ManifestError('invalid namespace fields')
        entry['stated'] = _hex(entry['stated'], '64')
    if 'layout_at' in obj:
        obj['layout_at'] = _hex(obj['layout_at'], '1,64')
    return obj


def parse_manifest_bytes(data):
    try:
        return parse_manifest_text(data.decode('utf-8', errors='strict'))
    except UnicodeDecodeError as exc:
        raise ManifestError('invalid UTF-8') from exc


def _sha3_root(identifier):
    first = hashlib.sha3_256(identifier.encode('utf-8')).digest()
    intermediate = (int.from_bytes(first, 'big') - 1) % MOD
    return '0x' + (hashlib.sha3_256(intermediate.to_bytes(32, 'big')).digest()[:31] + b'\0').hex()


def check_manifest(manifest, filename='', keccak_fn=keccak256):
    findings = []
    contract = manifest['contract']
    def add(target, check_id, severity, message, expected=None, stated=None, diagnosis=None):
        findings.append(dict(file=filename, contract=contract, target=target, check_id=check_id, severity=severity, diagnosis=diagnosis, expected=expected, stated=stated, message=message))
    slots = []
    for entry in manifest['erc1967']:
        label, stated = entry['label'], entry['stated']
        raw = keccak_fn(label.encode('utf-8'))
        expected = f'0x{(int.from_bytes(raw, "big") - 1) % MOD:064x}'
        slots.append((expected, stated))
        if label not in KNOWN:
            add(label, 'erc1967-slot', 'warning', 'unknown ERC-1967 label', expected, stated)
        if stated != expected:
            diag = 'missing-minus-one' if stated == '0x' + raw.hex() else None
            suffix = f' [{diag}]' if diag else ''
            add(label, 'erc1967-slot', 'error', f'ERC-1967 slot mismatch{suffix} (expected={expected} stated={stated})', expected, stated, diag)
    roots = []
    for entry in manifest['namespaces']:
        ident, stated, annotation = entry['id'], entry['stated'], entry['annotation']
        h1 = keccak_fn(ident.encode('utf-8'))
        inter = (int.from_bytes(h1, 'big') - 1) % MOD
        h2 = keccak_fn(inter.to_bytes(32, 'big'))
        expected = '0x' + (h2[:31] + b'\0').hex()
        roots.append((ident, expected, stated))
        if not ident or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c in '\u0085\u2028\u2029' for c in ident):
            add(ident, 'erc7201-root', 'error', 'namespace id must be non-empty and contain no whitespace or control characters')
        wanted = 'erc7201:' + ident
        if annotation != wanted:
            add(ident, 'erc7201-root', 'error', f'annotation mismatch (expected={wanted} stated={annotation})', wanted, annotation)
        if stated != expected:
            hex_str = format(inter, 'x')
            trunc = hex_str[:-1] if len(hex_str) % 2 else hex_str
            if stated == _sha3_root(ident):
                diag = 'sha3-not-keccak'
            elif stated == '0x' + (keccak_fn(h1)[:31] + b'\0').hex():
                diag = 'missing-minus-one'
            elif len(hex_str) < 64 and stated == '0x' + (keccak_fn(bytes.fromhex(trunc))[:31] + b'\0').hex():
                diag = 'unpadded-intermediate'
            elif stated == '0x' + h2.hex() or stated[:64] == expected[:64]:
                diag = 'missing-mask'
            else:
                diag = None
            suffix = f' [{diag}]' if diag else ''
            add(ident, 'erc7201-root', 'error', f'ERC-7201 root mismatch{suffix} (expected={expected} stated={stated})', expected, stated, diag)
    for j, (ident, expected, stated) in enumerate(roots):
        if any(old[0] == ident for old in roots[:j]):
            add(ident, 'collisions', 'error', f'duplicate namespace id {ident!r}', expected, stated)
        for old_id, old_expected, old_stated in roots[:j]:
            if old_id != ident and (expected == old_expected or stated == old_stated):
                add(ident, 'collisions', 'error', f'namespace roots collide (expected={expected} stated={stated})', expected, stated)
    for ident, expected, stated in roots:
        for slot_expected, slot_stated in slots:
            if {expected, stated} & {slot_expected, slot_stated}:
                add(ident, 'collisions', 'error', f'namespace root collides with ERC-1967 slot (expected={expected} stated={stated})', expected, stated)
    if 'layout_at' in manifest and roots:
        layout = manifest['layout_at']
        for ident, expected, stated in roots:
            if layout in (expected, stated):
                add(ident, 'collisions', 'error', f'layout_at collides with namespace root (expected={expected} stated={layout})', expected, layout)
        add('layout_at', 'collisions', 'warning', f'layout_at ({layout}) is present with namespaces; multi-slot overlap ranges are not computed', None, layout)
    return findings


def escape_text(value):
    result = ''
    for c in value:
        n = ord(c)
        if c in '\n\r\t':
            result += {'\n': r'\n', '\r': r'\r', '\t': r'\t'}[c]
        elif n < 32 or n == 127:
            result += f'\\x{n:02x}'
        elif c in '\u0085\u2028\u2029':
            result += f'\\u{n:04x}'
        else:
            result += c
    return result


def format_finding(finding):
    f = {k: escape_text(finding[k]) for k in ('file', 'contract', 'target', 'message')}
    return f"{f['file']}:{f['contract']}:{f['target']} {finding['check_id']} {finding['severity']}: {f['message']}"


def run_cli(argv, stdout=None, stderr=None, keccak_fn=keccak256):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    files = []
    json_mode = False
    separator = False
    help_requested = False
    for arg in argv:
        if not separator and arg == '--':
            separator = True
        elif not separator and arg in ('-h', '--help'):
            help_requested = True
        elif not separator and arg == '--json':
            json_mode = True
        elif not separator and arg.startswith('-'):
            print(f'unknown option: {escape_text(arg)}', file=stderr)
            return 2
        else:
            files.append(arg)
    if help_requested:
        print('usage: python3 -B -m namespace_slot_check [--json] FILE...\nChecks constants against formulas only; does not parse Solidity or prove upgrade safety.', file=stdout)
        return 0
    if not files:
        print('at least one FILE is required', file=stderr)
        return 2
    if not verify_keccak_self_test(keccak_fn):
        print('keccak-self-test failed', file=stderr)
        return 2
    manifests = []
    try:
        for filename in files:
            manifests.append(parse_manifest_bytes(Path(filename).read_bytes()))
    except (OSError, ManifestError, ValueError) as exc:
        print(f'invalid manifest: {escape_text(str(exc))}', file=stderr)
        return 2
    findings = []
    for filename, manifest in zip(files, manifests):
        findings.extend(check_manifest(manifest, filename, keccak_fn))
    errors = sum(f['severity'] == 'error' for f in findings)
    warnings = sum(f['severity'] == 'warning' for f in findings)
    if json_mode:
        print(json.dumps(dict(ok=errors == 0, files=files, summary=dict(errors=errors, warnings=warnings), findings=findings), ensure_ascii=True, indent=2), file=stdout)
    else:
        for finding in findings:
            print(format_finding(finding), file=stdout)
    return 1 if errors else 0


def main_cli() -> int:
    """Run the command-line interface with the process arguments."""
    import sys
    return run_cli(sys.argv[1:])

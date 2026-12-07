import hashlib
import io
import json
import os
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from namespace_slot_check import (ManifestError, check_manifest, format_finding, keccak256,
                                  parse_manifest_bytes, parse_manifest_text, run_cli,
                                  verify_keccak_self_test)

MAIN = '0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500'
ZERO = '0x' + '00' * 32


def manifest(namespaces=None, erc1967=None, **extra):
    return dict(contract='C', erc1967=erc1967 or [], namespaces=namespaces or [], **extra)


def ns(ident='example.main', stated=MAIN, annotation=None):
    return dict(id=ident, stated=stated, annotation='erc7201:' + ident if annotation is None else annotation)


def parsed(data):
    return parse_manifest_text(json.dumps(data))


def cli(args, fn=keccak256):
    out, err = io.StringIO(), io.StringIO()
    code = run_cli(args, out, err, fn)
    return code, out.getvalue(), err.getvalue()


class NamespaceTests(unittest.TestCase):
    def test_keccak_self_test_and_rate_boundaries(self):
        self.assertTrue(verify_keccak_self_test())
        self.assertEqual(keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(keccak256(b'abc').hex(), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        self.assertEqual(hashlib.sha3_256(b'').hexdigest(), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a')
        self.assertNotEqual(hashlib.sha3_256(b'').digest(), keccak256(b''))
        for n, digest in [(135, '34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446'), (136, 'a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e'), (137, 'd869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39')]:
            self.assertEqual(keccak256(b'a' * n).hex(), digest)

    def test_keccak_self_test_failure_exits_2_before_file_read(self):
        for args in [['missing'], ['--json', 'missing']]:
            code, out, err = cli(args, lambda b: hashlib.sha3_256(b).digest())
            self.assertEqual((code, out), (2, ''))
            self.assertIn('keccak-self-test', err)

    def test_erc1967_known_slots_pass(self):
        entries = json.loads(Path('samples/valid.json').read_text())['erc1967']
        self.assertEqual([e['stated'] for e in entries], ['0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc', '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50', '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103'])
        for e in entries:
            e['stated'] = '0x' + e['stated'][2:].upper()
        self.assertEqual(check_manifest(parsed(manifest(erc1967=entries))), [])

    def test_erc1967_missing_minus_one_and_generic_mismatch(self):
        for value, diag in [('0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbd', 'missing-minus-one'), (ZERO, None)]:
            finding = check_manifest(manifest(erc1967=[dict(label='eip1967.proxy.implementation', stated=value)]))[0]
            self.assertEqual((finding['check_id'], finding['severity'], finding['diagnosis']), ('erc1967-slot', 'error', diag))

    def test_erc1967_unknown_label_warns_and_still_checks_slot(self):
        label = 'synthetic.label'
        expected = f'0x{(int.from_bytes(keccak256(label.encode()), "big") - 1) % (1 << 256):064x}'
        for value, severities in [(expected, ['warning']), (ZERO, ['warning', 'error'])]:
            self.assertEqual([f['severity'] for f in check_manifest(manifest(erc1967=[dict(label=label, stated=value)]))], severities)
        data = manifest(erc1967=[dict(label=label, stated=expected)])
        with patch('namespace_slot_check.Path.read_bytes', return_value=json.dumps(data).encode()):
            code, out, err = cli(['--json', 'memory'])
        self.assertEqual((code, err), (0, ''))
        self.assertEqual([f['severity'] for f in json.loads(out)['findings']], ['warning'])

    def test_erc7201_known_vectors_pass(self):
        data = parsed(json.loads(Path('samples/valid.json').read_text()))
        self.assertEqual([n['stated'] for n in data['namespaces']], [MAIN, '0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300', '0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00', '0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00', '0x328ee25326c3ebe3f9905b1a22261d22daeda5a0557e5524036fc10eff807d00', '0x38a40b892e9f976df6eb233878d559437f95935ad7939ea77fd772644c647800'])
        self.assertEqual(check_manifest(data), [])

    def test_erc7201_diagnoses_sha3_missing_minus_one_missing_mask_and_generic(self):
        for value, diag in [('4d6f6459a8116f426ee9646e6bb584f3420ee101f73692745698315c05494f00', 'sha3-not-keccak'), ('46ed8b7601ba58d665ddd6876501cbb2d7c16ba6a610cd10d9e6bb00efe9c100', 'missing-minus-one'), ('183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab5da', 'missing-mask'), ('00' * 32, None)]:
            self.assertEqual(check_manifest(manifest([ns(stated='0x' + value)]))[0]['diagnosis'], diag)

    def test_erc7201_diagnoses_unpadded_intermediate_nibble_and_byte(self):
        for ident, value in [('example.ns15', '756a3864c96fde4eb9fef94d72fcb85afed6f2deff145b82357fb727bd49d400'), ('example.ns78', 'dcc9e3dae54448db494430b3a3b2112662fdd4701d6a528b81137e7cb0f5f700')]:
            self.assertEqual(check_manifest(manifest([ns(ident, '0x' + value)]))[0]['diagnosis'], 'unpadded-intermediate')

    def test_erc7201_annotation_mismatch_and_invalid_id_escaping(self):
        self.assertIn('annotation mismatch', check_manifest(manifest([ns(annotation='erc7201:example.other')]))[0]['message'])
        for ident in ['example main', '', 'x\ny', 'x\ry', 'x\u2028y']:
            f = check_manifest(manifest([ns(ident)]))[0]
            self.assertEqual(f['severity'], 'error')
            line = format_finding(f)
            self.assertNotIn('\n', line)
            self.assertNotIn('\r', line)
            self.assertNotIn('\u2028', line)

    def test_collisions_duplicate_id_and_shared_root_across_distinct_ids(self):
        for entries in [[ns(), ns()], [ns(), ns('other')]]:
            findings = [f for f in check_manifest(manifest(entries)) if f['check_id'] == 'collisions']
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]['severity'], 'error')

    def test_collisions_namespace_vs_erc1967(self):
        entry = dict(label='eip1967.proxy.implementation', stated=MAIN)
        self.assertTrue(any(f['check_id'] == 'collisions' for f in check_manifest(manifest([ns()], [entry]))))

    def test_collisions_layout_at_equal_root_and_warning_only_0x2a(self):
        f = check_manifest(parsed(manifest([ns()], layout_at=MAIN)))
        self.assertEqual([x['severity'] for x in f], ['error', 'warning'])
        f = check_manifest(parsed(manifest([ns()], layout_at='0x2a')))
        self.assertEqual([x['severity'] for x in f], ['warning'])
        self.assertEqual(check_manifest(parsed(manifest(layout_at='0x2a'))), [])
        # A warning alone yields a successful JSON result.
        from unittest.mock import patch
        with patch('namespace_slot_check.Path.read_bytes', return_value=json.dumps(manifest([ns()], layout_at='0x2a')).encode()):
            code, out, _ = cli(['--json', 'memory'])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)['ok'])

    def test_multi_file_collisions_isolated_per_file(self):
        code, out, err = cli(['samples/valid.json', 'samples/valid.json'])
        self.assertEqual((code, out, err), (0, '', ''))

    def test_cli_samples_valid_and_fail_text_and_json(self):
        self.assertEqual(cli(['samples/valid.json']), (0, '', ''))
        code, out, err = cli(['--json', 'samples/valid.json'])
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), dict(ok=True, files=['samples/valid.json'], summary=dict(errors=0, warnings=0), findings=[]))
        code, out, err = cli(['samples/fail.json'])
        self.assertEqual((code, err), (1, ''))
        self.assertEqual(out, Path('tests/fixtures/fail_output.txt').read_text())
        code, out, _ = cli(['--json', 'samples/fail.json'])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)['summary'], dict(errors=10, warnings=1))

    def test_cli_help_and_missing_or_unknown_options(self):
        for opt in ['--help', '-h']:
            code, out, err = cli([opt])
            self.assertEqual((code, err), (0, ''))
            self.assertIn('usage', out)
        for args in [[], ['--bogus'], ['--json', '--bogus'], ['--help', '--bogus'], ['-h', '--json', '--bogus']]:
            code, out, err = cli(args)
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err)

    def test_cli_exit_2_on_invalid_json_bad_stated_63_and_missing_namespaces(self):
        for path in ['tests/fixtures/invalid_json.json', 'tests/fixtures/bad_stated_63.json', 'tests/fixtures/missing_namespaces.json', 'missing']:
            for prefix in [[], ['--json']]:
                code, out, err = cli(prefix + [path])
                self.assertEqual((code, out), (2, ''))
                self.assertTrue(err)

    def test_strict_parser_rejects_bom_duplicate_keys_nonfinite_and_unknown_keys(self):
        for data in [b'\xef\xbb\xbf{}', b'\xff']:
            with self.assertRaises(ManifestError):
                parse_manifest_bytes(data)
        texts = ['{"contract":"C","contract":"D","erc1967":[],"namespaces":[]}', '{"contract":"C","erc1967":[],"namespaces":[],"x":NaN}', '{"x":Infinity}', '[]', '{"contract":"C","erc1967":[],"namespaces":[],"unknown":0}', '{"contract":"C","erc1967":[{"label":"x","stated":"' + ZERO + '","x":1}],"namespaces":[]}', '{"erc1967":[],"namespaces":[]}', '{"contract":"C","namespaces":[]}']
        for text in texts:
            with self.subTest(text=text), self.assertRaises(ManifestError):
                parse_manifest_text(text)

    def test_strict_hex_rejects_trailing_newline_and_bad_layout_at(self):
        for value in ['0x' + 'a' * 64 + '\n', '0X' + 'a' * 64, '0x' + 'a' * 65]:
            with self.assertRaises(ManifestError):
                parsed(manifest([ns(stated=value)]))
        for value in ['', '0x', '0X2a', '0x2a\n', '0x' + 'a' * 65, None, 42, True]:
            with self.assertRaises(ManifestError):
                parsed(manifest(layout_at=value))

    def test_cli_prevalidates_all_files_before_stdout(self):
        from unittest.mock import patch
        for prefix in [[], ['--json']]:
            code, out, err = cli(prefix + ['samples/fail.json', 'tests/fixtures/invalid_json.json'])
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err)
            for field in ['contract', 'label', 'id', 'annotation']:
                data = manifest([ns()], [dict(label='valid', stated=ZERO)])
                if field == 'contract':
                    data[field] = '\ud800'
                elif field == 'label':
                    data['erc1967'][0][field] = '\ud800'
                else:
                    data['namespaces'][0][field] = '\ud800'
                payload = json.dumps(data).encode('utf-8')
                with patch('namespace_slot_check.Path.read_bytes', side_effect=[Path('samples/fail.json').read_bytes(), payload]):
                    code, out, err = cli(prefix + ['samples/fail.json', 'memory'])
                self.assertEqual((code, out), (2, ''))
                self.assertTrue(err)

    def test_readme_and_export_hygiene(self):
        readme = Path('README.md').read_text()
        for phrase in ['checks constants against formulas only', 'does not parse Solidity', 'does not compare storage layouts between versions', 'OpenZeppelin upgrades-core', 'slither-check-upgradeability', 'does not prove a contract is upgrade-safe', 'not security-audit advice']:
            self.assertIn(phrase, readme)
        forbidden = ['big' + 'degenenergy', 'software' + '-factory', '@superficial' + 'SI', 'codex' + '-local', 'rusty' + '-prod-codex', 'indexer' + '-v3', '/home/' + 'factory', 'Mi' + 'ke', 'Grok' + ' Boss', 'Travis' + ' Martin']
        patterns = [r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
                    r'#\d+', r'\b(?:issue|goal|spec|ticket)\s*#?\d+\b']
        for root, dirs, files in os.walk('.'):
            at_root = Path(root) == Path('.')
            if at_root:
                dirs[:] = [d for d in dirs if d not in ('.git', '.github')]
            for name in files:
                if at_root and name == '.git':
                    continue
                path = Path(root) / name
                contents = str(path) + '\n' + path.read_text(encoding='utf-8')
                for word in forbidden:
                    self.assertNotIn(word.lower(), contents.lower(), str(path))
                for pattern in patterns:
                    self.assertIsNone(re.search(pattern, contents, re.IGNORECASE), str(path))


if __name__ == '__main__':
    unittest.main()

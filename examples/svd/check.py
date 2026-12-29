"""Run the selected-function example against the seven synthetic Thumb functions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


CASES = [  # symbol suffix, entry, transfer, direction, bits, SVD result
    ('read32', 0x00, 0x02, 'read', 32, 'READ32'),
    ('write16', 0x0c, 0x0e, 'write', 16, 'WRITE16'),
    ('read8', 0x18, 0x1a, 'read', 8, 'width_mismatch'),
    ('indirect_known', 0x24, 0x28, 'read', 32, 'READ32'),
    ('indirect_unknown', 0x30, 0x30, 'read', 32, 'unknown_target'),
    ('macro_write', 0x34, 0x38, 'write', 16, 'WRITE16'),
    ('macro_read', 0x40, 0x42, 'read', 32, 'READ32'),
]
BASE = 0x08000000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zword', required=True)
    parser.add_argument('--fixture', type=Path, default=Path(__file__).with_name('fixture'))
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('run without -O: this regression uses assertions')
    fixture = args.fixture.resolve()
    svd = fixture / 'aliases.svd'
    digest = hashlib.sha256(svd.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        store, elf = work / 'store', work / 'access.elf'
        subprocess.run([os.environ.get('ARM_GCC', 'arm-none-eabi-gcc'), '-mcpu=cortex-m3', '-mthumb',
                        '-O1', '-g', '-nostdlib', '-Wl,-Ttext=0x08000000,-e,alias_read32',
                        fixture / 'alias_access.c', fixture / 'alias_target.c', '-o', elf], check=True)

        def native(command, *arguments):
            return json.loads(subprocess.check_output([args.zword, command, '--store', store, *arguments]))

        for suffix, entry, site, direction, bits, expected in CASES:
            name = 'alias_' + suffix
            start, transfer = hex(BASE + entry), hex(BASE + site)
            path = work / (name + '.json')
            cmd = [args.zword, 'svd-explain', elf, start, '--svd', svd, '--store', store, '--export', path]
            if suffix == 'macro_write':
                decoded = native('decompile', elf, start, '--evidence')
                binary_id = decoded['binary_id']
                assert any((line.get('source') or {}).get('address') == start and '0x31' in line['text']
                           for line in decoded['lines']), decoded
                inst = native('instructions-at', binary_id, transfer, '--count', '1')['instructions'][0]
                assert inst['address'] == transfer and inst['instruction'].split()[0] == 'strh', inst
                note_args = [binary_id, '--kind', 'address_comment', '--address', transfer]
                prior = 'Manual bench note\nkeep this line'
                assert native('annotate', *note_args, '--value', prior)['status'] == 'applied'
                cmd.append('--comments')
            subprocess.run(cmd, check=True)
            doc = json.loads(path.read_text())
            assert doc['schema'] == 1 and all(r['svd']['sha256'] == digest and r['engine'].lower() == 'zword'
                                              for r in doc['records']), doc
            row, = [r for r in doc['records'] if r['site'] == transfer]
            obs, view = row['observed'], row['svd']
            assert (obs['direction'], obs['width_bits']) == (direction, bits), row
            assert obs['address'] == (None if expected == 'unknown_target' else '0x40002000'), row
            resolved = expected in ('READ32', 'WRITE16')
            assert view['status'] == ('resolved' if resolved else expected), row
            assert view['alias'] == ('ALIASPORT.' + expected if resolved else None), row
            assert view['candidates'] == ([] if expected == 'unknown_target' else ['ALIASPORT.READ32', 'ALIASPORT.WRITE16']), row
            assert obs['value'] == (0x31 if suffix == 'macro_write' else None), row
            assert obs['slice'] == ([4, 2] if suffix == 'macro_read' else None), row
            fields = {'macro_read': ['MODE[5:4]'], 'macro_write': ['ENABLE[0]=1', 'MODE[5:4]=3 (RUN)']}
            assert view['fields'] == fields.get(suffix, []), row
            if suffix == 'macro_write':
                first = native('annotations', *note_args, '--full')
                saved = first['entries'][0]['value'].splitlines()
                assert saved[:-1] == prior.splitlines(), first
                for expected_text in ('ALIASPORT.WRITE16 = 0x31;', 'ENABLE[0]=1', 'MODE[5:4]=3 (RUN)'):
                    assert expected_text in saved[-1], first
                subprocess.run(cmd, check=True)
                second = native('annotations', *note_args, '--full')
                assert first == second, second
                assert not native('annotations', binary_id, '--kind', 'address_comment', '--address', start)['entries']
        # The same store instruction now targets the second register in the second
        # cluster of a peripheral derived from a forward declaration.
        expanded = native('svd-explain', elf, hex(BASE + 0x34), '--svd', fixture / 'cluster_array.svd')
        write, = [r for r in expanded['records'] if r['site'] == hex(BASE + 0x38)]
        assert write['observed']['address'] == '0x40002000', write
        assert write['svd']['alias'] == 'ALIASPORT.BANKB.COMMAND[1]', write
        assert write['svd']['fields'] == ['MODE[5:4]=3 (RUN)'], write

        if args.evidence_dir:
            args.evidence_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / 'alias_macro_write.json', args.evidence_dir / 'zword.json')
    print('Seven native Zword fixture cases and the inherited cluster-array layout passed.')


if __name__ == '__main__':
    main()

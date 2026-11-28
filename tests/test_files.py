from unittest.mock import patch

import pytest

from nomad_plugins.files import atomic_text_output


@pytest.mark.parametrize('encoding', ['utf-8', 'utf-8-sig'])
def test_atomic_output_creates_parents_and_preserves_encoding(tmp_path, encoding):
    output = tmp_path / 'nested' / 'result.txt'
    with atomic_text_output(output, encoding=encoding) as stream:
        stream.write('NOMAD ä\n')
        assert not output.exists()
    assert output.read_bytes() == 'NOMAD ä\n'.encode(encoding)
    assert list(output.parent.iterdir()) == [output]


@pytest.mark.parametrize('failure', ['write', 'sync', 'replace'])
@pytest.mark.parametrize('existing', [False, True])
def test_atomic_output_cleans_up_on_failure(tmp_path, failure, existing):
    output = tmp_path / 'result.txt'
    if existing:
        output.write_text('original', encoding='utf-8')
    target = 'fsync' if failure == 'sync' else 'replace'
    with patch(f'nomad_plugins.files.os.{target}', side_effect=OSError('failed')):
        with pytest.raises(OSError, match='failed'):
            with atomic_text_output(output) as stream:
                stream.write('partial')
                if failure == 'write':
                    raise OSError('failed')
    if existing:
        assert output.read_text(encoding='utf-8') == 'original'
    else:
        assert not output.exists()
    assert list(tmp_path.glob('.*.tmp')) == []

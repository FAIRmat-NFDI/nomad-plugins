import pytest

from nomad_plugins.files import atomic_text_output


def test_atomic_text_output_writes_new_file(tmp_path):
    output = tmp_path / 'catalogue.json'

    with atomic_text_output(output) as stream:
        stream.write('{"plugins": []}\n')

    assert output.read_text(encoding='utf-8') == '{"plugins": []}\n'
    assert list(tmp_path.glob('*.tmp')) == []


def test_atomic_text_output_creates_parent_directories(tmp_path):
    output = tmp_path / 'nested' / 'dir' / 'catalogue.json'

    with atomic_text_output(output) as stream:
        stream.write('hello\n')

    assert output.read_text(encoding='utf-8') == 'hello\n'
    assert list(output.parent.glob('*.tmp')) == []


def test_atomic_text_output_replaces_existing_file_atomically(tmp_path):
    output = tmp_path / 'catalogue.json'
    output.write_text('old content\n', encoding='utf-8')

    with atomic_text_output(output) as stream:
        stream.write('new content\n')
        assert output.read_text(encoding='utf-8') == 'old content\n'

    assert output.read_text(encoding='utf-8') == 'new content\n'
    assert list(tmp_path.glob('*.tmp')) == []


def test_atomic_text_output_preserves_existing_file_and_cleans_up_on_error(tmp_path):
    output = tmp_path / 'catalogue.json'
    output.write_text('existing content\n', encoding='utf-8')

    with pytest.raises(RuntimeError, match='write failed'):
        with atomic_text_output(output) as stream:
            stream.write('partial content')
            raise RuntimeError('write failed')

    assert output.read_text(encoding='utf-8') == 'existing content\n'
    assert list(tmp_path.glob('*.tmp')) == []
    assert list(tmp_path.glob('.*.tmp')) == []

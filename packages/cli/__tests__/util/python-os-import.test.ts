import { describe, it, expect } from 'vitest';
import { ensurePythonOsImport } from '../../src/util/python-os-import.js';

const USE = "key = os.environ.get('NAME')\n";
const DOC = '"' + '""';

describe('ensurePythonOsImport', () => {
  it('leaves a source that binds os at module level as it is', () => {
    for (const source of [
      `import os\n${USE}`,
      `import os.path\n${USE}`,
      `import sys, os\n${USE}`,
      `import json, os.path, sys\n${USE}`,
      `import sys; import os\n${USE}`,
      `import sys, \\\n    os\n${USE}`,
      `try:\n    import os\nexcept ImportError:\n    raise\n${USE}`,
      `from compat import (\n    sys,\n    os,\n)\n${USE}`,
      `${USE}import os\n`,
    ]) {
      expect(ensurePythonOsImport(source), source).toBe(source);
    }
  });

  it('adds the import when os is bound only somewhere else, or under another name', () => {
    for (const source of [
      USE,
      `import osx\n${USE}`,
      `import os as operating_system\n${USE}`,
      `import os.path as osp\n${USE}`,
      `from os import path\n${USE}`,
      `def main():\n    import os\n    return os.getcwd()\n${USE}`,
      `class Config:\n    import os\n${USE}`,
      `def main(): import os\n${USE}`,
      `if True:\n    def main():\n        import os\n${USE}`,
      `text = "import os"\n${USE}`,
      `# import os\n${USE}`,
    ]) {
      const result = ensurePythonOsImport(source);
      expect(result, source).not.toBeNull();
      expect(result!.split('\n').filter(line => line === 'import os'), source).toHaveLength(1);
      expect(result!.replace('import os\n', ''), source).toBe(source);
    }
  });

  it('does not count an import os line inside a docstring', () => {
    const source = `${DOC}Usage:\n\nimport os\n${DOC}\n${USE}`;
    expect(ensurePythonOsImport(source)).toBe(`${DOC}Usage:\n\nimport os\n${DOC}\nimport os\n${USE}`);
  });

  it('puts the import at the top of a source with nothing above its first statement', () => {
    expect(ensurePythonOsImport(`import sys\n\n${USE}`)).toBe(`import os\nimport sys\n\n${USE}`);
  });

  it('puts the import after a shebang and the comment lines that lead the file', () => {
    const head = '#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n\n# Licensed to nobody.\n';
    expect(ensurePythonOsImport(`${head}\n${USE}`)).toBe(`${head}import os\n\n${USE}`);
  });

  it('puts the import after the docstring, whatever quotes it', () => {
    expect(ensurePythonOsImport(`${DOC}Doc.${DOC}\n${USE}`)).toBe(`${DOC}Doc.${DOC}\nimport os\n${USE}`);
    expect(ensurePythonOsImport(`'''Doc.\n\nMore.\n'''  # noqa\n\n${USE}`)).toBe(`'''Doc.\n\nMore.\n'''  # noqa\nimport os\n\n${USE}`);
    expect(ensurePythonOsImport(`r"Doc \\d."\n${USE}`)).toBe(`r"Doc \\d."\nimport os\n${USE}`);
  });

  it('puts the import after every __future__ import, one that spans lines included', () => {
    const head = `# tool\n${DOC}Doc.${DOC}\n\n# why\nfrom __future__ import (\n    annotations,\n)\nfrom __future__ import division\n`;
    expect(ensurePythonOsImport(`${head}\nimport sys\n${USE}`)).toBe(`${head}import os\n\nimport sys\n${USE}`);
  });

  it('puts the import before a first statement that only starts with a string', () => {
    const source = `"NAME".lower()\n${USE}`;
    expect(ensurePythonOsImport(source)).toBe(`import os\n${source}`);
  });

  it('keeps the line endings and the byte order mark of the source', () => {
    expect(ensurePythonOsImport(`${DOC}Doc.${DOC}\r\n${USE.trimEnd()}\r\n`)).toBe(`${DOC}Doc.${DOC}\r\nimport os\r\n${USE.trimEnd()}\r\n`);
    expect(ensurePythonOsImport(`\uFEFF${USE}`)).toBe(`\uFEFFimport os\n${USE}`);
  });

  it('starts a new line for the import when the source ends inside its head', () => {
    expect(ensurePythonOsImport(`${DOC}key = os.environ.get('NAME')${DOC}`)).toBe(`${DOC}key = os.environ.get('NAME')${DOC}\nimport os\n`);
  });

  it('gives null for a source it cannot place the import in with certainty', () => {
    for (const source of [
      `${DOC}Doc that never closes.\n${USE}`,
      `${USE}text = '''never closes\n`,
      `${USE}text = "never closes\n`,
      `from __future__ import (\n    annotations,\n${USE}`,
      `${DOC}Doc.${DOC}; debug = True\n${USE}`,
      `from __future__ import annotations; debug = True\n${USE}`,
    ]) {
      expect(ensurePythonOsImport(source), source).toBeNull();
    }
  });

  it('adds nothing on a second pass', () => {
    const once = ensurePythonOsImport(`#!/usr/bin/env python3\n${DOC}Doc.${DOC}\nfrom __future__ import annotations\n${USE}`);
    expect(once).not.toBeNull();
    expect(ensurePythonOsImport(once!)).toBe(once);
  });
});

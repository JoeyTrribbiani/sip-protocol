export function auditPackageFiles(files) {
  if (!Array.isArray(files) || files.length === 0) return ['invalid'];

  const errors = new Set();
  const seen = new Set();
  for (const file of files) {
    if (typeof file !== 'string' || file.length === 0 || file.trim() !== file) {
      errors.add('invalid');
      continue;
    }
    if (file.startsWith('/') || /^[A-Za-z]:[\\/]/.test(file)) {
      errors.add('absolute');
    }
    if (file.split(/[\\/]/).some(part => part === '.' || part === '..')) {
      errors.add('traversal');
    }
    if (file.includes('\\')) errors.add('separator');
    if (seen.has(file)) errors.add('duplicate');
    seen.add(file);
  }

  return ['invalid', 'absolute', 'traversal', 'separator', 'duplicate']
    .filter(code => errors.has(code));
}

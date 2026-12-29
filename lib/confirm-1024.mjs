// 核验握手实现返回的公开元数据。实际密钥确认由 Python 完成。
const requiredFields = ['suite', 'keys_match', 'steps', 'public_key_bytes', 'ciphertext_bytes'];

function confirmProfile(r, only1024) {
  try {
    if (r === null || typeof r !== 'object' || Array.isArray(r) ||
        !requiredFields.every(field => Object.hasOwn(r, field))) return false;
    const { suite, keys_match, steps, public_key_bytes, ciphertext_bytes } = r;
    if (keys_match !== true || steps !== 3) return false;
    if (suite === 'EN-PQ-1024') {
      return public_key_bytes === 1568 && ciphertext_bytes === 1568;
    }
    return !only1024 && suite === 'EN-PQ' &&
      public_key_bytes === 1184 && ciphertext_bytes === 1088;
  } catch {
    return false;
  }
}

export function confirmHybrid(r) {
  return confirmProfile(r, false);
}

export function confirm1024(r) {
  return confirmProfile(r, true);
}

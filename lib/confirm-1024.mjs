// 核验握手实现返回的公开元数据。实际密钥确认由 Python 完成。
export function confirm1024(r) {
  return r.suite === "EN-PQ-1024" &&
    r.keys_match === true &&
    r.steps === 3 &&
    r.public_key_bytes === 1568 &&
    r.ciphertext_bytes === 1568;
}

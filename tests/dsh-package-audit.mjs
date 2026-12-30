import test from "node:test";
import assert from "node:assert/strict";
import { auditPackageFiles } from "../scripts/dsh-package-audit.mjs";
import pkg from "../package.json" with { type: "json" };

test("真实 package.json 的 files 清单通过校验", () => {
  assert.deepEqual(auditPackageFiles(pkg.files), []);
});

test("非数组、空数组和非字符串元素只返回 invalid", () => {
  for (const value of [null, undefined, "lib/index.mjs", 1, { 0: "lib/index.mjs" }]) {
    assert.deepEqual(auditPackageFiles(value), ["invalid"]);
  }
  assert.deepEqual(auditPackageFiles([]), ["invalid"]);
  for (const value of [null, undefined, 1, true, {}, ["lib/index.mjs"]]) {
    assert.deepEqual(auditPackageFiles([value]), ["invalid"]);
  }
});

test("空白及首尾空白字符串返回 invalid", () => {
  assert.deepEqual(auditPackageFiles([""]), ["invalid"]);
  assert.deepEqual(auditPackageFiles([" \t\r\n"]), ["invalid"]);
  assert.deepEqual(auditPackageFiles([" lib/index.mjs"]), ["invalid"]);
  assert.deepEqual(auditPackageFiles(["lib/index.mjs\n"]), ["invalid"]);
});

test("无效元素跳过其余检查且不掩盖有效重复", () => {
  assert.deepEqual(
    auditPackageFiles([" C:\\lib\\..\\index.mjs", " C:\\lib\\..\\index.mjs"]),
    ["invalid"],
  );
  assert.deepEqual(
    auditPackageFiles(["lib/index.mjs", "lib/index.mjs", " \\lib\\index.mjs"]),
    ["invalid", "duplicate"],
  );
});

test("普通相对路径、通配符和非单独点段通过", () => {
  const files = [
    "lib/index.mjs",
    "assets/*.py",
    "lib/.../index.mjs",
    "lib/.gitkeep",
    "lib/..hidden",
    "lib/a..b.mjs",
    "C:lib/index.mjs",
  ];
  const original = [...files];
  assert.deepEqual(auditPackageFiles(files), []);
  assert.deepEqual(files, original);
});

test("绝对路径和英文字母盘符返回 absolute", () => {
  assert.deepEqual(auditPackageFiles(["/lib/index.mjs"]), ["absolute"]);
  assert.deepEqual(auditPackageFiles(["C:/lib/index.mjs"]), ["absolute"]);
  assert.deepEqual(auditPackageFiles(["d:\\lib\\index.mjs"]), ["absolute", "separator"]);
  assert.deepEqual(auditPackageFiles(["/lib/../index.mjs"]), ["absolute", "traversal"]);
});

test("按两种分隔符拆段后的点和双点返回 traversal", () => {
  assert.deepEqual(auditPackageFiles(["./lib/index.mjs"]), ["traversal"]);
  assert.deepEqual(auditPackageFiles(["lib/./index.mjs"]), ["traversal"]);
  assert.deepEqual(auditPackageFiles(["lib/../index.mjs"]), ["traversal"]);
  assert.deepEqual(auditPackageFiles(["lib\\..\\index.mjs"]), ["traversal", "separator"]);
});

test("包含反斜杠的相对路径返回 separator", () => {
  assert.deepEqual(auditPackageFiles(["lib\\index.mjs"]), ["separator"]);
  assert.deepEqual(auditPackageFiles(["lib\\sub\\index.mjs"]), ["separator"]);
  assert.deepEqual(auditPackageFiles(["lib/index.mjs\\"]), ["separator"]);
});

test("未跳过的精确重复字符串返回 duplicate", () => {
  assert.deepEqual(auditPackageFiles(["lib/index.mjs", "lib/index.mjs"]), ["duplicate"]);
  assert.deepEqual(
    auditPackageFiles(["lib/index.mjs", "docs/dsh-integration.md", "lib/index.mjs"]),
    ["duplicate"],
  );
});

test("重复判断大小写敏感且不做路径归一化", () => {
  assert.deepEqual(
    auditPackageFiles([
      "lib/index.mjs",
      "LIB/index.mjs",
      "lib//index.mjs",
      "lib/index.mjs/",
    ]),
    [],
  );
});

test("有其他路径问题的重复仍计入并保持错误顺序", () => {
  assert.deepEqual(
    auditPackageFiles([
      "/lib/index.mjs",
      "/lib/index.mjs",
      "lib/../index.mjs",
      "lib/../index.mjs",
      "lib\\index.mjs",
      "lib\\index.mjs",
    ]),
    ["absolute", "traversal", "separator", "duplicate"],
  );
});

test("单路径多错及重复按完整固定顺序返回", () => {
  assert.deepEqual(
    auditPackageFiles(["C:\\lib\\..\\index.mjs"]),
    ["absolute", "traversal", "separator"],
  );
  assert.deepEqual(
    auditPackageFiles(["C:\\lib\\..\\index.mjs", "C:\\lib\\..\\index.mjs"]),
    ["absolute", "traversal", "separator", "duplicate"],
  );
});

test("全部错误码混合时按固定顺序去重且不受输入顺序影响", () => {
  const files = [
    "lib\\dup.mjs",
    "lib\\dup.mjs",
    "lib/../dup.mjs",
    "lib/../dup.mjs",
    "/lib/dup.mjs",
    "/lib/dup.mjs",
    " \t",
  ];
  const expected = ["invalid", "absolute", "traversal", "separator", "duplicate"];
  assert.deepEqual(auditPackageFiles(files), expected);
  assert.deepEqual(auditPackageFiles([...files].reverse()), expected);
});

test("校验不修改输入数组", () => {
  const files = Object.freeze(["/lib/index.mjs", 7, "lib\\index.mjs"]);
  const original = [...files];
  assert.deepEqual(auditPackageFiles(files), ["invalid", "absolute", "separator"]);
  assert.deepEqual(files, original);
});

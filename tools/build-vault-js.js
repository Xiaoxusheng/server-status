#!/usr/bin/env node
// 零外部依赖预编译脚本：复用仓库自带 tools/babel.min.js 将 web/vault-app.jsx 预编译，
// 并内联注入 templates/vault.html 的标记块（保持单文件模板与登录边界，无需浏览器端 babel）。
// 用法：node tools/build-vault-js.js（编辑 web/vault-app.jsx 后重新执行即可更新 vault.html）
const fs = require('fs');
const path = require('path');
const Babel = require('./babel.min.js');

const root = path.join(__dirname, '..');
const srcPath = path.join(root, 'web', 'vault-app.jsx');
const htmlPath = path.join(root, 'templates', 'vault.html');

const START_MARK = '<script>/*VAULT_APP_JS_START*/';
const END_MARK = '/*VAULT_APP_JS_END*/</script>';
const SRC_TAG = '<script src="/vault-app.js" defer></script>';

const src = fs.readFileSync(srcPath, 'utf8');
const res = Babel.transform(src, {
  presets: ['react'],
  compact: false,
  comments: false,
  filename: 'vault-app.jsx',
});

// 内联前转义 </script，防止编译产物中的字符串字面量提前闭合脚本块（<\/script 在 JS 中语义等价）
const code = res.code.replace(/<\/script/gi, '<\/script').trim();

const banner = '// AUTO-GENERATED from web/vault-app.jsx via `node tools/build-vault-js.js`. Do not edit directly.\n';
const block = START_MARK + '\n' + banner + code + '\n' + END_MARK;

let html = fs.readFileSync(htmlPath, 'utf8');
const startIdx = html.indexOf(START_MARK);
const endIdx = html.indexOf(END_MARK);
if (startIdx >= 0 && endIdx > startIdx) {
  html = html.slice(0, startIdx) + block + html.slice(endIdx + END_MARK.length);
} else if (html.includes(SRC_TAG)) {
  html = html.replace(SRC_TAG, block);
} else {
  console.error('vault.html 中找不到注入点（既无标记块也无 vault-app.js 引用）');
  process.exit(1);
}
fs.writeFileSync(htmlPath, html, 'utf8');
console.log('Inlined vault-app (' + Buffer.byteLength(code, 'utf8') + ' bytes) into ' + path.relative(root, htmlPath));

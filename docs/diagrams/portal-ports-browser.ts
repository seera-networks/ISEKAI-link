// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: 'ブラウザで見るなら localhost：secure context のまま、ホスト名検査にも当たらない', legend: false}).add(
    caption('ブラウザで見るなら localhost：secure context のまま、ホスト名検査にも当たらない', {bold: true, tone: 'text'}),
    areas(`
      browser  .  local  .  dev
      browser  .  comp   .  dev
    `, {
      browser: box({title: '手元のブラウザ', body: 'Claude が言った URL を開く', tone: 'accent'}),
      local: box({title: 'http://localhost:5173（主な経路）', body: 'portal-client --on-demand --map 5173:dev:5173\nsecure context ○　Vite のホスト名検査 ○', tone: 'solid'}),
      comp: box({title: 'http://epyc.isekai.internal:5173', body: 'Companion（仮想 IP）\nsecure context ×　Vite のホスト名検査 ×\nssh などに向く', tone: 'muted'}),
      dev: box({title: 'epyc の開発サーバ', body: '127.0.0.1:5173\n（dev:5173 として開けてある）'}),
    }, {cols: [3, 1, 5, 1, 3], gap: 16, rowGap: 24}),
    connect('browser:right', 'local:left'),
    connect('browser:right', 'comp:left', {line: 'dashed'}),
    connect('local:right', 'dev:left'),
    connect('comp:right', 'dev:left', {line: 'dashed'}),
  );

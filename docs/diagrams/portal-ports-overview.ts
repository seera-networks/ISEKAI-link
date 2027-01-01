// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, group, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: '開けたポートにだけ、手元のブラウザから届く', legend: false}).add(
    caption('開けたポートにだけ、手元のブラウザから届く', {bold: true, tone: 'text'}),
    areas(`
      win    .    claude  .
      win    .    check   dev
    `, {
      win: group([
        box({id: 'browser', title: 'ブラウザ', body: 'http://epyc.isekai.internal:5173'}),
        box({id: 'companion', title: 'ISEKAI Companion', body: 'tcp/3000-8999 = dev\n→ dev:5173 を要求', tone: 'accent'}),
      ], {title: '手元の端末（Windows など）'}),
      claude: box({title: 'Claude（サーバ機の上）', body: 'npm run dev で 5173 を立てる\nportal-server --expose 5173', tone: 'accent'}),
      check: box({title: 'portal-server', body: '1. 上限（portal-server.toml）の範囲内か\n2. いま開いているか\n両方満たせば中継する', tone: 'solid'}),
      dev: box({title: '開発サーバ', body: '127.0.0.1:5173\n外に待ち受けを増やさない'}),
    }, {cols: [4, 1, 4, 3], gap: 24, rowGap: 56}),
    connect('browser:bottom', 'companion:top'),
    connect('companion:right', 'check:left', {label: 'dev:5173'}),
    connect('claude:bottom', 'check:top', {label: '制御チャネル（本人だけ）'}),
    connect('check:right', 'dev:left'),
  );

// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect, branch} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: '逆向き：サーバ機の Claude が、手元の PC の端末と回線を使う', legend: false}).add(
    caption('逆向き：サーバ機の Claude が、手元の PC の端末と回線を使う', {bold: true, tone: 'text'}),
    areas(`
      hs      .   hp      hp
      claude  .   .       .
      client  .   server  adb
      client  .   server  proxy
    `, {
      hs: head('サーバ機（クラウドなど）'),
      hp: head('手元の PC（Windows など）'),
      claude: box({title: 'Claude', body: 'adb install / shell / logcat\ncurl（HTTPS_PROXY を指定）', tone: 'accent'}),
      client: box({title: 'portal-client', body: '--request-open local:8080\n--map 15037:local:5037\n--map 18080:local:8080', tone: 'solid'}),
      server: box({title: 'ISEKAI Companion（出す側）', body: '5037：依頼があればすぐ開ける\n8080：通知して、人が許可したら開ける', tone: 'solid'}),
      adb: box({title: 'adb サーバ :5037', body: 'USB でつないだ Android 端末'}),
      proxy: box({title: 'HTTP プロキシ :8080', body: '手元の回線でサイトに届く'}),
    }, {cols: [4, 1, 4, 4], gap: 24, rowGap: 24}),
    connect('claude:bottom', 'client:top'),
    connect('client:right', 'server:left', {label: '依頼と中継'}),
    branch('server:right', [{to: 'adb:left'}, {to: 'proxy:left'}]),
  );

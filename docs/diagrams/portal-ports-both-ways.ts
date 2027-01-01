// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: 'どちらのマシンも、portal-server で出し、portal-client か Companion で使う', legend: false, accept: {'graph-disconnected': '2 つの向きを並べた図で、それぞれが別の接続である'}}).add(
    caption('どちらのマシンも、portal-server で出し、portal-client か Companion で使う', {bold: true, tone: 'text'}),
    areas(`
      hs       .  hp
      claude   .  local
      client   .  pserver
      sserver  .  companion
      dev      .  browser
    `, {
      hs: head('サーバ機（epyc）'),
      hp: head('手元の PC（pc）'),
      claude: box({title: 'Claude', body: 'adb / curl（HTTPS_PROXY）', tone: 'accent'}),
      browser: box({title: 'ブラウザ', body: 'http://localhost:5173', tone: 'accent'}),
      client: box({title: 'portal-client（使う）', body: '--peer pc\n--map 15037:local:5037', tone: 'solid'}),
      companion: box({title: 'portal-client / Companion（使う）', body: '--map 5173:dev:5173\nCompanion は承認の通知も出す', tone: 'solid'}),
      sserver: box({title: 'portal-server（出す）', body: 'portal-server.toml\n[dynamic.dev]', tone: 'new'}),
      pserver: box({title: 'portal-server（出す）', body: '同じ形の portal-server.toml\n[dynamic.local]', tone: 'new'}),
      dev: box({title: '開発サーバ', body: '127.0.0.1:5173'}),
      local: box({title: 'adb サーバ :5037\nプロキシ :8080', body: '手元の端末と回線'}),
    }, {cols: [5, 2, 5], gap: 24, rowGap: 20}),
    connect('claude:bottom', 'client:top'),
    connect('browser:top', 'companion:bottom'),
    connect('client:right', 'pserver:left', {label: 'local:5037'}),
    connect('companion:left', 'sserver:right', {label: 'dev:5173'}),
    connect('sserver:bottom', 'dev:top'),
    connect('pserver:top', 'local:bottom'),
  );

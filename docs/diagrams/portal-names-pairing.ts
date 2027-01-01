// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'blue', title: 'ペアリングの行に別名を載せる：名前は ID と同じ経路で届く', legend: false}).add(
    caption('ペアリングの行に別名を載せる：名前は ID と同じ経路で届く', {bold: true, tone: 'text'}),
    areas(`
      server  .  proxy
      line    .  proxy
      client  .  proxy
      store   .  .
    `, {
      server: box({title: '1. サーバで portal-server --pair', body: 'コードを発行し、貼り付け用の行を印字する。名前は --device-name か OS のホスト名', tone: 'solid'}),
      line: box({title: '2. 貼り付け用の行を、人が運ぶ', body: 'portal-client --pair K7QM-3XPD --peer ep:7f3c9e21…f1a2b3c --alias epyc', tone: 'accent'}),
      client: box({title: '3. 手元の PC で貼って実行', body: '--alias の値は、貼る前に書き換えてよい', tone: 'solid'}),
      store: box({title: '4. 手元に残るもの', body: 'portal-peers.json：ペアリング（ID）\nportal-aliases.json：epyc → ep:7f3c…'}),
      proxy: box({title: 'Proxy', body: 'コードを引き換えて Grant を作るだけ。ID と名前の組は通らないので、すり替えられない', tone: 'muted'}),
    }, {cols: [7, 1, 4], gap: 24, rowGap: 24}),
    connect('server:bottom', 'line:top'),
    connect('line:bottom', 'client:top'),
    connect('client:bottom', 'store:top'),
    connect('client:right', 'proxy:left', {label: 'コードだけ', line: 'dashed'}),
  );

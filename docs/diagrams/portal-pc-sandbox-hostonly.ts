// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: 'Sandbox はホストとだけ話し、出入りはホストの ISEKAI を通る', legend: false}).add(
    caption('Sandbox はホストとだけ話し、出入りはホストの ISEKAI を通る', {bold: true, tone: 'text'}),
    areas(`
      hs      .  hh     .  hb
      claude  .  relay  .  sandbox
      net     .  proxy  .  sandbox
    `, {
      hs: head('外'),
      hh: head('ホスト（手元の PC）'),
      hb: head('Windows Sandbox'),
      claude: box({title: 'サーバ機の Claude', body: 'ビルドと試験を依頼'}),
      relay: box({title: 'portal-server（入る口）', body: '承認と記録\nSandbox の ssh へ中継', tone: 'solid'}),
      sandbox: box({title: 'Sandbox', body: 'ホストとだけ通信できる\n家の LAN には届かない', tone: 'new'}),
      proxy: box({title: 'プロキシ（出る口）', body: '決まった行き先だけ\ncrates.io、npm など', tone: 'solid'}),
      net: box({title: 'インターネット', body: '許した行き先だけ', tone: 'muted'}),
    }, {cols: [4, 1, 4, 1, 4], gap: 16, rowGap: 28}),
    connect('claude:right', 'relay:left', {label: 'ISEKAI'}),
    connect('relay:right', 'sandbox:left', {label: '入る'}),
    connect('sandbox:left', 'proxy:right', {label: '出る'}),
    connect('proxy:left', 'net:right'),
  );

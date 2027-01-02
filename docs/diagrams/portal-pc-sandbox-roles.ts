// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: 'Claude は利用者のセッションではなく、区画の中で動く', legend: false}).add(
    caption('Claude は利用者のセッションではなく、区画の中で動く', {bold: true, tone: 'text'}),
    areas(`
      hs      .  hp       hp
      claude  .  isekai   user
      .       .  sandbox  lan
    `, {
      hs: head('サーバ機'),
      hp: head('手元の Windows の PC'),
      claude: box({title: 'Claude', body: 'ビルド、試験、操作を依頼'}),
      isekai: box({title: 'ISEKAI（portal-server、Companion）', body: '誰が、いつまで、誰の許可で\n承認（Windows Hello）と記録', tone: 'solid'}),
      sandbox: box({title: '区画（OS の機能）', body: 'Windows Sandbox など\n交換用のフォルダだけを共有', tone: 'new'}),
      user: box({title: '利用者のセッション', body: 'ログイン済みのブラウザ\nホームフォルダ、社内のファイル', tone: 'muted'}),
      lan: box({title: '家の LAN、インターネット', body: '区画からは絞る\n（② のプロキシの規則を通す）', }),
    }, {cols: [4, 1, 5, 4], gap: 20, rowGap: 24}),
    connect('claude:right', 'isekai:left', {label: 'ISEKAI'}),
    connect('isekai:bottom', 'sandbox:top', {label: '起動・中継'}),
    connect('sandbox:right', 'lan:left', {label: '絞る', dashed: true}),
    connect('isekai:right', 'user:left', {label: '貸さない', dashed: true}),
  );

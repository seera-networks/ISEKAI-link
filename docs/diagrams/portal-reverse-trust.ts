// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: '逆向きでは、信頼の低いサーバ機から、信頼の高い家の中へ入ってくる', legend: false}).add(
    caption('逆向きでは、信頼の低いサーバ機から、信頼の高い家の中へ入ってくる', {bold: true, tone: 'text'}),
    areas(`
      hl      .  hh      hh
      claude  .  pc      devices
      .       .  lan     net
    `, {
      hl: head('信頼が低い側'),
      hh: head('信頼が高い側（手元と家の中）'),
      claude: box({title: 'サーバ機の Claude', body: '自律して動く\n読んだ文書の指示に従う恐れ', tone: 'danger'}),
      pc: box({title: '手元の PC（出す側）', body: '何を出すか、誰が許すかを決める\n承認・本人確認（Windows Hello）', tone: 'solid'}),
      devices: box({title: 'PC につないだ機器', body: 'Android、マイコン\nセキュリティキー、カメラ'}),
      lan: box({title: '家の LAN の機器', body: 'テレビ、プリンター、NAS\n認証なしで受けるものが多い', tone: 'changed'}),
      net: box({title: '手元の回線の先', body: 'インターネットへ\n家の回線の IP で出る', tone: 'changed'}),
    }, {cols: [4, 1, 4, 4], gap: 20, rowGap: 24}),
    connect('claude:right', 'pc:left', {label: '依頼'}),
    connect('pc:right', 'devices:left'),
    connect('pc:bottom', 'lan:top'),
    connect('pc:bottom', 'net:top', {route: 'elbow'}),
  );

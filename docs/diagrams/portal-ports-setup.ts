// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const person = {tone: 'accent' as const};
const auto = {tone: 'muted' as const};
const claude = {tone: 'new' as const};

export default () =>
  diagram({theme: 'teal', title: '手元の PC を Endpoint にする準備：人がするのは最初の 2 つだけ', legend: false}).add(
    caption('手元の PC を Endpoint にする準備：人がするのは最初の 2 つだけ', {bold: true, tone: 'text'}),
    areas(`
      h1 h1 h3 h4 h4
      s1 s2 s3 s4 s5
    `, {
      h1: caption('人（手元の PC）', {bold: true, tone: 'text'}),
      h3: caption('MSI が自動で', {bold: true, tone: 'text'}),
      h4: caption('サーバ機の Claude', {bold: true, tone: 'text'}),
      s1: box({title: '1. MSI を開く', body: 'Companion と\nportal-server が入る', ...person}),
      s2: box({title: '2. サインイン', body: '1 回だけ\n（本人確認）', ...person}),
      s3: box({title: '3. 登録とリスナ', body: '自己登録の窓を\n10 分だけ開ける', ...auto}),
      s4: box({title: '4. 自己登録', body: 'コードは打たない', ...claude}),
      s5: box({title: '5. 別名と --map', body: '名乗りから\n別名 pc を作る', ...claude}),
    }, {gap: 28, rowGap: 12}),
    connect('s1:right', 's2:left'),
    connect('s2:right', 's3:left'),
    connect('s3:right', 's4:left'),
    connect('s4:right', 's5:left'),
  );

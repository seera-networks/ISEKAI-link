// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: '毎回まっさらな Windows で試し、終われば何も残らない', legend: false}).add(
    caption('毎回まっさらな Windows で試し、終われば何も残らない', {bold: true, tone: 'text'}),
    areas(`
      a  b  c
      f  e  d
    `, {
      a: box({title: '1. Claude が依頼', body: '「Windows 版のビルドと試験」\n1 時間'}),
      b: box({title: '2. 利用者が許す', body: '通知を読んで指で許す\n（adb の計画と同じ承認）', tone: 'solid'}),
      c: box({title: '3. Sandbox が起動', body: 'まっさらな Windows\n交換用のフォルダだけ共有', tone: 'new'}),
      d: box({title: '4. ビルドと試験', body: 'インストール、起動、画面の確認\n利用者は自分の仕事を続ける', tone: 'new'}),
      e: box({title: '5. 成果物を受け取る', body: '交換用のフォルダに\n成果物とログ'}),
      f: box({title: '6. Sandbox を捨てる', body: '中身は何も残らない\n履歴だけが残る', tone: 'muted'}),
    }, {cols: [4, 4, 4], gap: 28, rowGap: 28}),
    connect('a:right', 'b:left'),
    connect('b:right', 'c:left'),
    connect('c:bottom', 'd:top'),
    connect('d:left', 'e:right'),
    connect('e:left', 'f:right'),
  );

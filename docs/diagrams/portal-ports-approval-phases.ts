// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: '承認の流れをいつ作るか（Q13。B に決定）。最終的な形はどちらも同じ', legend: false}).add(
    caption('承認の流れをいつ作るか（Q13。B に決定）。最終的な形はどちらも同じ', {bold: true, tone: 'text'}),
    areas(`
      ha   a7   a7
      hb   b7a  b7b
    `, {
      ha: head('A：まとめて作る'),
      hb: head('B：分けて作る（決定）'),
      a7: box({title: 'D7', body: '依頼、direct、approval、承認待ち、許可・拒否、2 分の期限、通知', tone: 'solid'}),
      b7a: box({title: 'D7a（先に）', body: '依頼と direct（adb）\n開いたことを知らせる通知（閉じるボタン付き）', tone: 'new'}),
      b7b: box({title: 'D7b（後で）', body: 'approval（プロキシ）\n承認待ち、許可・拒否、期限\nそれまでは手元で --expose', tone: 'solid'}),
    }, {cols: [3, 4, 4], gap: 24, rowGap: 24}),
    connect('b7a:right', 'b7b:left'),
  );

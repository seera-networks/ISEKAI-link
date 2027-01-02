// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: '利用者がするのは、通知を読んで許すことだけ（S1 の例）', legend: false}).add(
    caption('利用者がするのは、通知を読んで許すことだけ（S1 の例）', {bold: true, tone: 'text'}),
    areas(`
      a  b  c
      f  e  d
    `, {
      a: box({title: '1. Claude が依頼', body: '「実機で確かめたい」\nPixel の adb を 30 分'}),
      b: box({title: '2. 手元に通知', body: '誰が、何を、どれだけ、なぜ\nを読める', tone: 'accent'}),
      c: box({title: '3. 指で許す', body: 'Windows Hello\n外出中はスマートフォン', tone: 'solid'}),
      d: box({title: '4. 使っている間', body: 'タスクトレイに「使用中」\nいつでも「すべて止める」', tone: 'new'}),
      e: box({title: '5. 自動で閉じる', body: '30 分たつか\nClaude が「終わり」と言う'}),
      f: box({title: '6. 履歴に残る', body: '誰が、何に、いつ\n拒否したものも残る', tone: 'muted'}),
    }, {cols: [4, 4, 4], gap: 28, rowGap: 28}),
    connect('a:right', 'b:left'),
    connect('b:right', 'c:left'),
    connect('c:bottom', 'd:top'),
    connect('d:left', 'e:right'),
    connect('e:left', 'f:right'),
  );

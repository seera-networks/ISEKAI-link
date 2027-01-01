// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, decisionLadder} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: 'サーバ機から開ける依頼が来たとき、手元の PC の Companion が決める順序'}).add(
    decisionLadder(
      [
        {q: '依頼元が peers に無い、または exclude にある？', yes: '拒否', tone: 'solid-danger'},
        {q: 'direct の範囲？（例：5037）', yes: 'すぐ開ける'},
        {q: 'approval の範囲？（例：8000-8999）', yes: '通知して、人が許可したら開ける（2 分応答が無ければ拒否）'},
      ],
      {label: '拒否', sub: 'どちらの範囲にも無い', tone: 'solid-danger'},
      {yes: 'はい', no: 'いいえ'},
    ),
  );

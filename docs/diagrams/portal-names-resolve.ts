// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, decisionLadder} from 'svg-diagram';

export default () =>
  diagram({theme: 'blue', title: '--peer の値から接続先を決める順序'}).add(
    decisionLadder(
      [
        {q: 'ep: で始まる？', yes: 'その Endpoint ID に接続'},
        {q: 'portal-aliases.json に別名がある？', yes: '別名が指す Endpoint ID に接続'},
      ],
      {label: 'エラー', sub: '登録済みの別名を並べる。サーバの名乗りでは引かない', tone: 'solid-danger'},
      {yes: 'はい', no: 'いいえ'},
    ),
  );

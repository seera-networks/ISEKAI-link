// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, decisionLadder} from 'svg-diagram';

export default () =>
  diagram({theme: 'blue', title: '--peer の値から接続先を決める順序'}).add(
    decisionLadder(
      [
        {q: 'ep: と 64 文字の ID？', yes: 'その Endpoint ID に接続'},
        {q: 'ep: と ID の先頭（4 文字以上）？', yes: '手元のペアリング記録で一意に前方一致すれば、その ID に接続（Proxy の一覧とは照合しない）'},
        {q: 'portal-aliases.json に別名がある？', yes: '別名が指す Endpoint ID に接続'},
      ],
      {label: 'エラー', sub: '候補と登録済みの別名を並べる。サーバの名乗りでは引かない', tone: 'solid-danger'},
      {yes: 'はい', no: 'いいえ'},
    ),
  );

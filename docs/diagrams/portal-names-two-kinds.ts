// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'blue', title: '名前は 2 種類。接続先を決めるのは手元の別名だけ', legend: false}).add(
    caption('名前は 2 種類。接続先を決めるのは手元の別名だけ', {bold: true, tone: 'text'}),
    areas(`
      alias   decide
      ann     show
    `, {
      alias: box({title: '別名（alias）', body: 'クライアントの利用者が付ける\nportal-aliases.json に保存\n自分で書いたので信頼できる', tone: 'accent'}),
      decide: box({title: '接続先を決める', body: '--peer epyc\nCompanion の server = "epyc"', tone: 'solid'}),
      ann: box({title: '名乗り（announced name）', body: 'サーバの運用者が付ける\nリスナの metadata.label で届く\n自己申告。誰でも epyc と名乗れる'}),
      show: box({title: '表示するだけ', body: '--peers の一覧\nエラーで ID の横に出す', tone: 'muted'}),
    }, {cols: [5, 4], gap: 72, rowGap: 56}),
    connect('alias:right', 'decide:left', {label: '引く'}),
    connect('ann:right', 'show:left', {label: '見せる'}),
    connect('ann:top', 'alias:bottom', {label: 'ペアリング時に一度だけ、初期値にする', line: 'dashed'}),
  );

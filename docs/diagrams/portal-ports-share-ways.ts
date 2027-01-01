// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: '手元の PC で出す 2 つの仕組み（Q12。未決・両案併記）', legend: false}).add(
    caption('手元の PC で出す 2 つの仕組み（Q12。未決・両案併記）', {bold: true, tone: 'text'}),
    areas(`
      ha   ha   .  hb   hb
      ae   ap   .  be   bp
      an   an   .  bn   bn
    `, {
      ha: head('A：独立した Endpoint（いまの §8）'),
      hb: head('B：手元の PC が張った接続の上'),
      ae: box({title: 'epyc', body: 'portal-client --peer pc', tone: 'solid'}),
      ap: box({title: '手元の PC', body: 'portal-server（常駐）\nリスナと Grant を持つ', tone: 'new'}),
      be: box({title: 'epyc', body: 'PC が張った接続の上で\nストリームを開く', tone: 'solid'}),
      bp: box({title: '手元の PC', body: 'Companion が接続を張り\n中で serve を回す', tone: 'new'}),
      an: box({title: '利点と代償', body: 'PC が接続していなくても、epyc から使い始められる\n代償：常駐 2 つ、Grant、Endpoint の共有の確認'}),
      bn: box({title: '利点と代償', body: '常駐は Companion だけ。依頼元は自分が接続した epyc に決まる\n代償：接続を保ち続けるモード、能力の交渉、非対称'}),
    }, {cols: [3, 3, 1, 3, 3], gap: 24, rowGap: 20}),
    connect('ae:right', 'ap:left', {label: 'epyc から'}),
    connect('bp:left', 'be:right', {label: 'PC から'}),
  );

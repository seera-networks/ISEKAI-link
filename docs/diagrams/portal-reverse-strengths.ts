// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption, connect} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});
const rows: [string, string, string, string][] = [
  ['端末ラボ', '端末は業者の棚。自分の SIM や周辺機器は使えない', '自分の端末で実機検証', 'SIM、NFC、Bluetooth、家の IoT ごと'],
  ['MCP のブリッジ', 'ツールごとに口を作る', '口の無い機材をそのまま', 'デバッガ、測定器、ROS、OctoPrint'],
  ['exit node', '全通信を丸ごと。依頼ごとの承認が無い', 'その作業・そのサイトだけ', '行き先を見せて人が許す'],
  ['RDP のリダイレクト', '人がつないでいる間だけ', '見ていないときに本人確認', 'スマートフォンで指紋'],
  ['CIBA', '承認だけ。通り道は開かない', '承認と同時に寿命つきで開く', '許していないものには届かない'],
  ['スマートホーム', '対応機器と専用のハブが前提', 'ハブ無しで口の無い機器も', '物理的な影響は毎回承認'],
];

const cells: Record<string, ReturnType<typeof box> | ReturnType<typeof caption>> = {
  hl: head('先行事例の制約'),
  hr: head('ISEKAI ならできること'),
};
rows.forEach(([t1, b1, t2, b2], i) => {
  cells[`l${i}`] = box({title: t1, body: b1, tone: 'muted'});
  cells[`r${i}`] = box({title: t2, body: b2, tone: 'solid'});
});

export default () =>
  diagram({theme: 'teal', title: 'どんなプロトコルでも、自分の環境のまま、承認と通り道を一体で', legend: false, accept: {'graph-disconnected': '先行事例ごとの対応を行ごとに並べた図で、行どうしはつながらない'}}).add(
    caption('どんなプロトコルでも、自分の環境のまま、承認と通り道を一体で', {bold: true, tone: 'text'}),
    areas(`
      hl . hr
      ${rows.map((_, i) => `l${i} . r${i}`).join('\n      ')}
    `, cells, {cols: [5, 1, 5], gap: 20, rowGap: 12}),
    ...rows.map((_, i) => connect(`l${i}:right`, `r${i}:left`)),
  );

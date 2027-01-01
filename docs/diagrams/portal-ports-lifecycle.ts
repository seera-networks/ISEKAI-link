// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, group, row, caption, connect} from 'svg-diagram';

export default () =>
  diagram({theme: 'teal', title: '開けたポートは、使わなくなれば自然に閉じる', legend: false}).add(
    caption('開けたポートは、使わなくなれば自然に閉じる', {bold: true, tone: 'text'}),
    areas(`
      closed  .  open
      conds   conds  conds
    `, {
      closed: box({title: '閉じている', body: '既定の状態\n上限の範囲内でも届かない', tone: 'muted'}),
      open: box({title: '開いている', body: 'dev:5173 が届く', tone: 'solid'}),
      conds: group([row([
        box({title: '待ち受けがいない', body: '開発サーバを止めた\n（2 回続けて確認）'}),
        box({title: '30 分無通信', body: '最後の接続が閉じてから'}),
        box({title: '12 時間', body: '開けてからの寿命の上限'}),
        box({title: '明示', body: '--unexpose\nコマンドの終了'}),
      ])], {title: '閉じる条件（どれか 1 つで閉じる。接続中のものは切らない）'}),
    }, {cols: [4, 3, 4], rowGap: 40}),
    connect('closed:right@0.3', 'open:left@0.3', {label: '--expose（上限の範囲内だけ）'}),
    connect('open:left@0.75', 'closed:right@0.75', {label: '閉じる条件'}),
  );

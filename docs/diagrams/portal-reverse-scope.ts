// 図のソース（svg-diagram）。SVG はここから生成する。手で編集しない。
// 再生成: package.json に "type": "module" のある作業場所で npm i svg-diagram@0.12.0 し、
//   npx svg-diagram build <この .ts> --out docs/diagrams/<同じ名前>.svg
import {diagram, areas, box, caption} from 'svg-diagram';

const head = (text: string) => caption(text, {bold: true, tone: 'text'});

export default () =>
  diagram({theme: 'teal', title: 'ISEKAI は「誰が、何に、いつまで、誰の許可で届くか」までを持つ', legend: false}).add(
    caption('ISEKAI は「誰が、何に、いつまで、誰の許可で届くか」までを持つ', {bold: true, tone: 'text'}),
    areas(`
      hc    hc    hc
      p1    p4    px
      base  base  base
      he    he    hn
      edge  edge  out
    `, {
      hc: head('中心：ISEKAI が作る'),
      p1: box({title: '① ポートを通す', body: 'adb、gdbserver、Ollama\n能力の単位の Grant、寿命', tone: 'solid'}),
      p4: box({title: '④ 人を借りる', body: '承認、通知、本人確認\nWindows Hello は OS の API', tone: 'solid'}),
      px: box({title: '② のうちプロキシ', body: '行き先の一覧、LAN への禁止\n同じ規則で判断する', tone: 'accent'}),
      base: box({title: '共通の土台', body: '出す側の規則、記録、止めるスイッチ（表示と操作は Companion）', tone: 'new'}),
      he: head('周辺：プラグイン、後から'),
      hn: head('持たない：別の計画で扱う'),
      edge: box({title: '② のうち家の LAN の機器、シリアル、USB', body: 'mDNS、Chromecast、プリンターの検出\n中心は「機器を名前で指定して通す」口だけ', tone: 'muted'}),
      out: box({title: '③ PC そのものを貸す', body: '区画は Windows Sandbox などに任せる\nISEKAI は区画へ届く口だけ（別の PR）', tone: 'muted'}),
    }, {cols: [4, 4, 4], gap: 20, rowGap: 16}),
  );

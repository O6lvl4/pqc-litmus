/* pqc-litmus: 画面の動き。判定は pqc.js がする。 */
(function () {
  'use strict';

  var CHROME_URL = 'https://blog.google/security/keeping-https-connections-safe-in-chrome/';
  var $ = function (id) { return document.getElementById(id); };

  // 証明書の中の名前は外から来た文字なので、必ず textContent で入れる。
  function el(tag, attrs, kids) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'class') node.className = attrs[k];
      else if (k === 'text') node.textContent = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (kid) {
      node.appendChild(typeof kid === 'string' ? document.createTextNode(kid) : kid);
    });
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function dateJa(d) {
    if (!d) return '';
    return d.getUTCFullYear() + '年' + (d.getUTCMonth() + 1) + '月' + d.getUTCDate() + '日';
  }

  // ---- 期限までの日数 ----

  (function () {
    var days = PQC.daysUntil(PQC.CHROME_DATE);
    var box = $('countdown');
    clear(box);
    if (days > 0) {
      box.appendChild(document.createTextNode('2027年3月15日まで、あと '));
      box.appendChild(el('strong', { text: String(days) }));
      box.appendChild(document.createTextNode(' 日'));
    } else {
      box.textContent = '2027年3月15日を過ぎています';
    }
    box.hidden = false;
  })();

  // ---- 結果を出す ----

  var lastHost = '';

  function verdictBox(kind, label, title, lines, main) {
    var box = el('div', { class: 'verdict ' + kind + (main ? ' main' : '') });
    box.appendChild(el('h3', {}, [el('span', { class: 'label', text: label }), title]));
    lines.forEach(function (line) { if (line) box.appendChild(el('p', { text: line })); });
    return box;
  }

  function caBox(r) {
    var p256 = r.cas.filter(function (ca) { return PQC.isP256(ca.key); });
    if (r.caVerdict === 'hit') {
      var ca = p256[0];
      var isIssuer = r.issuingCa === ca;
      return verdictBox('hit', '当てはまる', '2027年3月15日の変更に当てはまります', [
        (isIssuer ? 'この証明書を出した認証局「' : '証明書チェーンの中の認証局「') + ca.name + '」は、P-256 の鍵を使っています。',
        '証明書がこのままなら、2027年3月15日から Chrome で警告画面が出ます。',
        ca.inferred ? '認証局の証明書が入っていなかったので、証明書に付いている署名の長さから判断しました。' : ''
      ], true);
    }
    if (r.caVerdict === 'clear') {
      var issuer = r.issuingCa || r.cas[0];
      var rsaSmall = issuer.key.type === 'RSA' && issuer.key.bits && issuer.key.bits < 3072;
      return verdictBox('ok', '当てはまらない', '2027年3月15日の変更には当てはまりません', [
        'この証明書を出した認証局「' + issuer.name + '」の鍵は、' + PQC.keyLabel(issuer.key) + ' です。Chrome の発表の対象は、P-256 の鍵を使う認証局です。',
        rsaSmall ? 'Chrome が望ましいとしているのは、P-384 か、3072 ビット以上の RSA の鍵を使う認証局です。' : '',
        issuer.inferred ? '認証局の証明書が入っていなかったので、証明書に付いている署名から判断しました。' : ''
      ], true);
    }
    return verdictBox('unknown', 'わからない', '認証局の鍵を読み取れませんでした', [
      '方法2のコマンドの結果を貼ると、読み取れることがあります。'
    ], true);
  }

  function leafBox(r) {
    if (!r.leaf) return null;
    var label = PQC.keyLabel(r.leaf.key);
    if (r.leafVerdict === 'advise') {
      return verdictBox('advise', '勧められている', 'サーバー証明書の鍵は P-256 です', [
        '期限は決まっていません。Chrome は、別の種類の鍵に移すことを強く勧めています。'
      ]);
    }
    return verdictBox('ok', 'そのままでよい', 'サーバー証明書の鍵は ' + label + ' です', [
      'Chrome が移すことを勧めているのは、P-256 の鍵です。'
    ]);
  }

  function kexBox(r) {
    if (r.kexVerdict === 'ok') {
      return verdictBox('ok', '対応済み', '鍵交換は ' + r.kex.name + ' です', [
        '耐量子暗号との組み合わせになっています。'
      ]);
    }
    if (r.kexVerdict === 'advise') {
      var why = '';
      if (r.kexCaveat) {
        why = r.tool
          ? 'ただし、この結果は ' + r.tool.name + ' ' + r.tool.version + ' で取ったものです。新しい方式を申し出るのは OpenSSL 3.5 以上なので、サーバーが対応しているかどうかは、この結果からはわかりません。'
          : 'ただし、コマンドを打った側が古いと、サーバーが対応していても従来の方式になります。OpenSSL 3.5 以上で取った結果なら、サーバーの側がまだ対応していません。';
      } else {
        why = 'OpenSSL ' + r.tool.version + ' で取った結果なので、サーバーの側がまだ対応していません。';
      }
      return verdictBox(r.kexCaveat ? 'unknown' : 'advise', r.kexCaveat ? 'わからない' : '勧められている',
        '鍵交換は ' + r.kex.name + '（従来の方式）でした', [
          '期限は決まっていません。Chrome と Mozilla は X25519MLKEM768 を勧めています。',
          why
        ]);
    }
    return verdictBox('unknown', 'わからない', '鍵交換は、この方法ではわかりません', [
      '方法2で、OpenSSL 3.5 以上で取った結果を貼るとわかります。'
    ]);
  }

  function chainTable(r) {
    var table = el('table');
    table.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', { text: '何の証明書か' }), el('th', { text: '名前' }),
      el('th', { text: '鍵' }), el('th', { text: '有効期限' })
    ])]));
    var body = el('tbody');
    r.chain.forEach(function (c, i) {
      var role = (i === 0 && !c.isCA) ? 'サーバー証明書' : (c.selfSigned ? 'ルート認証局' : '認証局');
      var keyCell = el('td', { class: 'nowrap', text: PQC.keyLabel(c.key) });
      if (c.isCA && PQC.isP256(c.key)) keyCell.appendChild(el('span', { class: 'mark', text: '対象' }));
      body.appendChild(el('tr', {}, [
        el('td', { text: role }),
        el('td', { text: c.subject.cn || c.subject.o || '（名前なし）' }),
        keyCell,
        el('td', { class: 'nowrap', text: dateJa(c.notAfter) || '—' })
      ]));
    });
    r.cas.filter(function (ca) { return ca.inferred; }).forEach(function (ca) {
      var keyCell = el('td', { class: 'nowrap', text: PQC.keyLabel(ca.key) });
      if (PQC.isP256(ca.key)) keyCell.appendChild(el('span', { class: 'mark', text: '対象' }));
      body.appendChild(el('tr', {}, [
        el('td', { text: 'その上の認証局（署名から判断）' }),
        el('td', { text: ca.name }), keyCell, el('td', { text: '—' })
      ]));
    });
    table.appendChild(body);
    return el('div', { class: 'tablewrap' }, [table]);
  }

  function siteName(r) {
    if (lastHost) return lastHost;
    if (r.leaf) return r.leaf.subject.cn || r.leaf.names[0] || '';
    return '';
  }

  function templateText(r) {
    var ca = r.cas.filter(function (c) { return PQC.isP256(c.key); })[0];
    var host = siteName(r) || '（サイトのアドレス）';
    return [
      'お世話になっております。',
      '当社のサイト（' + host + '）の証明書について、確認させてください。',
      '',
      'Chrome は、ECDSA P-256 の鍵を使う認証局を、2027年3月15日から信頼しない予定だと発表しています。',
      '確認したところ、当社のサイトの証明書を発行している認証局（' + ca.name + '）は、P-256 の鍵を使っていました。',
      '',
      '次の3点を教えてください。',
      '1. P-256 でない鍵を使う認証局の証明書に、いつ切り替わりますか。',
      '2. 切り替えのときに、当社の側で必要な作業はありますか。',
      '3. 認証局を当社の側で選ぶ設定はありますか。',
      '',
      '参考：Chrome の発表',
      CHROME_URL
    ].join('\n');
  }

  function copyButton(getText, label) {
    var btn = el('button', { type: 'button', class: 'button ghost', text: label || 'コピー' });
    btn.addEventListener('click', function () {
      var text = getText();
      var done = function () {
        btn.textContent = 'コピーしました';
        setTimeout(function () { btn.textContent = label || 'コピー'; }, 1800);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
      } else { fallbackCopy(text); done(); }
    });
    return btn;
  }

  function fallbackCopy(text) {
    var ta = el('textarea', { class: 'visually-hidden' });
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) { /* コピーできないときは手で選んでもらう */ }
    document.body.removeChild(ta);
  }

  function showNext(r) {
    var body = $('next-body');
    clear(body);
    if (r.caVerdict === 'hit') {
      body.appendChild(el('ol', { class: 'steps' }, [
        el('li', { text: 'このサイトの証明書を、だれが取っているかを確かめます。サイトを作った会社、サーバーを借りている会社、CDN の会社のどれかであることが多いです。' }),
        el('li', { text: 'その相手に、下の文面で3つのことを聞きます。' }),
        el('li', { text: '切り替わったと連絡が来たら、このページでもう一度確かめます。' })
      ]));
      var text = templateText(r);
      body.appendChild(el('pre', { class: 'template', tabindex: '0', 'aria-label': '問い合わせの文面', text: text }));
      body.appendChild(el('div', { class: 'row' }, [copyButton(function () { return text; }, '文面をコピー')]));
      body.appendChild(el('p', { class: 'small', text: '自分たちで証明書を取っている場合は、P-256 でない鍵を使う認証局を選び直します。Chrome が望ましいとしているのは、P-384 か、3072 ビット以上の RSA の鍵を使う認証局です。' }));
    } else if (r.caVerdict === 'clear') {
      body.appendChild(el('p', { text: '証明書について、2027年3月15日までにしなければならないことはありません。' }));
      var advice = [];
      if (r.leafVerdict === 'advise') advice.push('サーバー証明書の鍵を、P-256 でない種類に替える（期限なし）');
      if (r.kexVerdict === 'advise' && !r.kexCaveat) advice.push('鍵交換を X25519MLKEM768 にする（期限なし。サーバーやライブラリの更新が要ることがあります）');
      if (advice.length) {
        body.appendChild(el('p', { text: '勧められていることは次のとおりです。' }));
        body.appendChild(el('ul', {}, advice.map(function (t) { return el('li', { text: t }); })));
      }
    } else {
      body.appendChild(el('p', { text: '読み取れなかったときは、方法2のコマンドの結果を貼ってみてください。' }));
    }
    $('next').hidden = false;
  }

  function show(r, note) {
    var body = $('result-body');
    clear(body);
    if (!r.chain.length) {
      body.appendChild(verdictBox('unknown', '読めない', '証明書を読み取れませんでした', [
        note || '証明書のファイルか、コマンドの結果を入れてください。',
        r.problems[0] || ''
      ], true));
      $('result').hidden = false;
      $('next').hidden = true;
      $('result').scrollIntoView({ behavior: 'smooth', block: 'start' });
      return;
    }
    var name = siteName(r);
    var subject = el('p', { class: 'subject' });
    if (name) subject.appendChild(el('strong', { text: name }));
    if (r.leaf && r.leaf.notAfter) subject.appendChild(document.createTextNode('　証明書の有効期限：' + dateJa(r.leaf.notAfter)));
    if (!r.leaf) subject.appendChild(document.createTextNode('サーバー証明書が入っていませんでした。認証局の証明書だけを読みました。'));
    body.appendChild(subject);

    body.appendChild(caBox(r));
    var lb = leafBox(r);
    if (lb) body.appendChild(lb);
    body.appendChild(kexBox(r));
    body.appendChild(el('h3', { text: '読み取った証明書チェーン' }));
    body.appendChild(chainTable(r));

    $('result').hidden = false;
    showNext(r);
    $('result').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // ---- 方法1：ファイル ----

  function readFile(file) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      show(PQC.analyze(''), 'ファイルが大きすぎます。証明書のファイルは、ふつう数キロバイトです。');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var bytes = new Uint8Array(reader.result);
      var head = '';
      for (var i = 0; i < Math.min(bytes.length, 4096); i++) head += String.fromCharCode(bytes[i]);
      lastHost = '';
      if (head.indexOf('-----BEGIN CERTIFICATE-----') >= 0) {
        show(PQC.analyze(new TextDecoder('utf-8').decode(bytes)));
      } else if (head.indexOf('-----BEGIN PKCS7-----') >= 0) {
        show(PQC.analyze(''), 'PKCS #7 の形式は読めません。保存するときに「Base64 エンコード ASCII 形式の証明書チェーン」を選んでください。');
      } else {
        var r = PQC.analyze(bytes);
        show(r, r.chain.length ? '' : 'このファイルは証明書として読めませんでした。保存するときに「Base64 エンコード ASCII 形式の証明書チェーン」を選んでください。');
      }
    };
    reader.readAsArrayBuffer(file);
  }

  $('file').addEventListener('change', function (e) {
    readFile(e.target.files[0]);
    e.target.value = '';
  });
  var drop = $('drop');
  ['dragenter', 'dragover'].forEach(function (name) {
    drop.addEventListener(name, function (e) { e.preventDefault(); drop.classList.add('over'); });
  });
  ['dragleave', 'drop'].forEach(function (name) {
    drop.addEventListener(name, function (e) { e.preventDefault(); drop.classList.remove('over'); });
  });
  drop.addEventListener('drop', function (e) {
    if (e.dataTransfer && e.dataTransfer.files.length) readFile(e.dataTransfer.files[0]);
  });

  // ---- 方法2：コマンド ----

  var currentCommand = '';
  function updateCommand() {
    var raw = $('host').value;
    var host = PQC.normalizeHost(raw);
    $('host-error').hidden = !raw.trim() || !!host;
    if (host) {
      currentCommand = PQC.opensslCommand(host);
      $('command').textContent = currentCommand;
    } else {
      currentCommand = '';
      $('command').textContent = '（アドレスを入れると、ここにコマンドが出ます）';
    }
    $('copy-command').disabled = !host;
    return host;
  }
  $('host').addEventListener('input', updateCommand);
  $('copy-command').parentNode.replaceChild(
    (function () {
      var btn = copyButton(function () { return currentCommand; });
      btn.id = 'copy-command';
      btn.disabled = true;
      return btn;
    })(),
    $('copy-command')
  );

  function readOutput() {
    var text = $('output').value;
    lastHost = PQC.normalizeHost($('host').value);
    var r = PQC.analyze(text);
    show(r, text.trim() ? '貼った文字の中に、証明書やその説明の行が見つかりませんでした。コマンドの結果を、最初から最後まで貼ってください。' : 'コマンドの結果を貼ってから押してください。');
  }
  $('read-output').addEventListener('click', readOutput);

  $('load-sample').addEventListener('click', function () {
    fetch('sample.txt').then(function (res) { return res.text(); }).then(function (text) {
      $('host').value = 'example.com';
      updateCommand();
      $('output').value = text;
      readOutput();
    }).catch(function () {
      show(PQC.analyze(''), '例を読み込めませんでした。');
    });
  });

  // ---- いま使っているブラウザの鍵交換 ----

  $('check-browser').addEventListener('click', function () {
    var box = $('browser-result');
    clear(box);
    box.appendChild(el('p', { class: 'small', text: '確かめています…' }));
    fetch('https://www.cloudflare.com/cdn-cgi/trace', { cache: 'no-store' })
      .then(function (res) { return res.text(); })
      .then(function (text) {
        // 自分の IP アドレスなども返ってくるので、鍵交換と TLS の行だけを使う。
        var kex = (/^kex=(.+)$/m.exec(text) || [])[1] || '';
        var tls = (/^tls=(.+)$/m.exec(text) || [])[1] || '';
        clear(box);
        var k = PQC.describeKex(kex);
        if (!k) {
          box.appendChild(verdictBox('unknown', 'わからない', '鍵交換を読み取れませんでした', []));
        } else if (k.pq) {
          box.appendChild(verdictBox('ok', '対応済み', 'このブラウザの鍵交換は ' + k.name + ' です', [
            '耐量子暗号との組み合わせで通信できています。' + (tls ? '（' + tls + '）' : '')
          ]));
        } else {
          box.appendChild(verdictBox('advise', '従来の方式', 'このブラウザの鍵交換は ' + k.name + ' でした', [
            'ブラウザを新しいバージョンに更新すると、X25519MLKEM768 になることがあります。' + (tls ? '（' + tls + '）' : '')
          ]));
        }
      })
      .catch(function () {
        clear(box);
        box.appendChild(verdictBox('unknown', 'わからない', '確かめられませんでした', [
          'Cloudflare のサーバーにつなげませんでした。社内のネットワークで止められていることがあります。'
        ]));
      });
  });

  // ---- 定期的に確かめているサイト ----

  var CA_TEXT = { hit: '当てはまる', clear: '当てはまらない', unknown: 'わからない' };
  var CA_CLASS = { hit: 'hit', clear: 'ok', unknown: '' };

  function showReport(report) {
    if (!report || !report.sites || !report.sites.length) return;
    var table = $('report-table');
    clear(table);
    table.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', { text: 'サイト' }), el('th', { text: '証明書を出した認証局' }),
      el('th', { text: 'その認証局の鍵' }), el('th', { text: 'サーバー証明書の鍵' }),
      el('th', { text: '鍵交換' }), el('th', { text: '3月15日の変更' })
    ])]));
    var body = el('tbody');
    report.sites.forEach(function (s) {
      if (s.error) {
        body.appendChild(el('tr', {}, [
          el('td', { text: s.host }),
          el('td', { colspan: '5', text: '確かめられませんでした（' + s.error + '）' })
        ]));
        return;
      }
      var v = s.verdict || {};
      body.appendChild(el('tr', {}, [
        el('td', { text: s.host }),
        el('td', { text: (s.issuer && s.issuer.name) || '—' }),
        el('td', { text: (s.issuer && s.issuer.key) || '—', class: 'nowrap ' + (v.ca === 'hit' ? 'hit' : '') }),
        el('td', { text: (s.leaf && s.leaf.key) || '—', class: 'nowrap ' + (v.leaf === 'advise' ? 'advise' : '') }),
        el('td', { text: (s.kex && s.kex.name) || '—', class: v.kex === 'ok' ? 'ok' : (v.kex === 'advise' ? 'advise' : '') }),
        el('td', { text: CA_TEXT[v.ca] || 'わからない', class: 'nowrap ' + (CA_CLASS[v.ca] || '') })
      ]));
    });
    table.appendChild(body);
    var when = report.checked_at ? new Date(report.checked_at) : null;
    $('report-meta').textContent = '確かめた日時：' +
      (when && !isNaN(when) ? when.toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' }) + '（日本時間）' : 'わからない') +
      (report.tool ? '　使ったもの：' + report.tool : '');
    $('report').hidden = false;
  }

  fetch('report.json', { cache: 'no-store' })
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(showReport)
    .catch(function () { /* 表がなくても、ほかの部分は使える */ });

  // 動作の確認用。?demo で方法2に例を入れ、?demo=file で方法1と同じ道筋（ファイル）で読む。
  var demo = /[?&]demo(?:=(\w+))?/.exec(location.search);
  if (demo && demo[1] === 'file') {
    fetch('sample.txt').then(function (res) { return res.arrayBuffer(); }).then(function (buf) {
      readFile(new File([buf], 'sample.pem'));
    });
  } else if (demo) {
    $('load-sample').click();
  }
})();

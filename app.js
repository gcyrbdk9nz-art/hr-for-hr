/* FTE / HHT — app dos gestores.
   Modo ADMIN: abre com PIN, vê total + todas as empresas e envia por WhatsApp/e-mail.
   Modo LINK (#/v/<id>/<chave>): quem recebe o link vê só o que o link libera. A chave vai no fragmento (#),
   que o navegador nunca envia ao servidor; os arquivos em d/ ficam criptografados (AES-GCM). */
(function () {
  'use strict';
  var $ = function (s) { return document.querySelector(s); };
  var app = $('#app'), elT = $('#titulo'), elS = $('#sub'), bV = $('#voltar'), bR = $('#refresh'), bX = $('#sair'), top = $('#top');
  var ADM = null, KEK = null, MODO = 'admin';
  var MES = ['janeiro', 'fevereiro', 'março', 'abril', 'maio', 'junho', 'julho', 'agosto', 'setembro', 'outubro', 'novembro', 'dezembro'];

  /* ---------- utilidades ---------- */
  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function nf(v, d) { if (v == null || v === '' || isNaN(v)) return '–'; return Number(v).toLocaleString('pt-BR', { minimumFractionDigits: d || 0, maximumFractionDigits: d || 0 }); }
  function sinal(v) { return (v > 0 ? '+' : '') + nf(v, 1) + '%'; }
  function toast(t) { var e = $('#toast'); e.textContent = t; e.hidden = false; clearTimeout(toast._t); toast._t = setTimeout(function () { e.hidden = true; }, 2400); }
  function b64d(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function b64ud(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return b64d(s); }
  function b64e(u) { var s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function cor(st) { return st === 'estouro' ? 'vermelho' : st === 'atenção' ? 'amarelo' : st === 'dentro' ? 'verde' : 'cinza'; }
  function stTxt(st) { return st === 'estouro' ? 'acima da meta' : st === 'atenção' ? 'atenção' : st === 'dentro' ? 'dentro da meta' : (st || 'sem meta'); }
  function dtBR(iso) { return iso.slice(8, 10) + '/' + iso.slice(5, 7); }
  function mesAno(ym) { return MES[+ym.slice(5, 7) - 1] + '/' + ym.slice(0, 4); }
  function atualizadoTxt(d) { var x = new Date(d.atualizadoEm); return 'Posição até ' + dtBR(d.corte) + ' · atualizado ' + x.toLocaleDateString('pt-BR') + ' ' + x.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }); }

  /* ---------- criptografia (WebCrypto, nativa do navegador) ---------- */
  function aesKey(raw) { return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']); }
  function abrir(file, raw) {
    return aesKey(raw).then(function (k) { return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(file.iv) }, k, b64d(file.ct)); })
      .then(function (buf) { return JSON.parse(new TextDecoder().decode(buf)); });
  }
  function kekDoPin(pin, file) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']).then(function (b) {
      return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64d(file.salt), iterations: file.iter }, b, 256);
    }).then(function (bits) { return new Uint8Array(bits); });
  }
  function baixar(nome) {
    if (window.FTE_DATA && window.FTE_DATA[nome]) return Promise.resolve(window.FTE_DATA[nome]);   // arquivo único: dados já embutidos
    if (location.protocol === 'file:') return Promise.reject(new Error('sem data.js'));
    return fetch('d/' + nome + '.enc?v=' + Date.now(), { cache: 'no-store' }).then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); });
  }


  /* ---------- Face ID / digital (WebAuthn + PRF): a senha fica guardada só no aparelho, cifrada por uma chave que só sai com o rosto ---------- */
  var FKEY = 'fte.face';
  function rnd(n) { return crypto.getRandomValues(new Uint8Array(n)); }
  function faceSalvo() { try { return JSON.parse(localStorage.getItem(FKEY) || 'null'); } catch (e) { return null; } }
  function faceSuportado() { return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext); }
  function chavePrf(bytes) { return crypto.subtle.importKey('raw', new Uint8Array(bytes).slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']); }
  function prfGet(credId, salt) {
    return navigator.credentials.get({ publicKey: { challenge: rnd(32), allowCredentials: [{ type: 'public-key', id: credId }], userVerification: 'required', timeout: 60000,
      extensions: { prf: { eval: { first: salt } } } } }).then(function (c) {
      var r = c.getClientExtensionResults(); return r && r.prf && r.prf.results && r.prf.results.first ? r.prf.results.first : null;
    });
  }
  function ativarFace(pin) {
    var salt = rnd(32);
    return navigator.credentials.create({ publicKey: { rp: { name: 'HR for HR' }, user: { id: rnd(16), name: 'hr-for-hr', displayName: 'HR for HR' }, challenge: rnd(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 60000,
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: { eval: { first: salt } } } } }).then(function (c) {
      var id = new Uint8Array(c.rawId), r = c.getClientExtensionResults();
      var first = r && r.prf && r.prf.results && r.prf.results.first;
      if (first) return { id: id, out: first };
      if (r && r.prf && r.prf.enabled === false) throw new Error('sem-prf');
      return prfGet(id, salt).then(function (o) { if (!o) throw new Error('sem-prf'); return { id: id, out: o }; });
    }).then(function (x) {
      return chavePrf(x.out).then(function (k) { var iv = rnd(12); return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, new TextEncoder().encode(pin)).then(function (ct) {
        localStorage.setItem(FKEY, JSON.stringify({ id: b64e(x.id), salt: b64e(salt), iv: b64e(iv), ct: b64e(new Uint8Array(ct)) })); }); });
    });
  }
  function senhaPeloRosto() {
    var f = faceSalvo(); if (!f) return Promise.reject(new Error('sem'));
    return prfGet(b64d(f.id), b64d(f.salt)).then(function (o) { if (!o) throw new Error('sem-prf'); return chavePrf(o); })
      .then(function (k) { return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(f.iv) }, k, b64d(f.ct)); })
      .then(function (b) { return new TextDecoder().decode(b); });
  }
  function entrarComSenha(pin, lembrar) {
    return baixar('admin').then(function (f) {
      return kekDoPin(pin, f).then(function (kek) {
        return abrir(f, kek).then(function (d) {
          KEK = kek; if (lembrar) { try { localStorage.setItem('fte.kek', b64e(kek)); } catch (e) { } }
          ADM = d; return d;
        });
      });
    });
  }
  function oferecerFace(pin) {
    if (!faceSuportado() || faceSalvo()) return;
    try { if (localStorage.getItem('fte.face.nao')) return; } catch (e) { }
    var sh = $('#sheet'); sh.hidden = false;
    sh.innerHTML = '<div class="box"><h3>🔐 Abrir com Face ID?</h3><p class="sub2">Da próxima vez o app abre com o seu rosto (ou digital), sem digitar a senha. A senha fica guardada só neste aparelho, trancada pelo Face ID.</p>' +
      '<div class="btns"><button class="btn" id="fsim">Ativar Face ID</button><button class="btn sec" id="fnao">Agora não</button></div></div>';
    var fecha = function () { sh.hidden = true; sh.innerHTML = ''; };
    $('#fnao').onclick = function () { try { localStorage.setItem('fte.face.nao', '1'); } catch (e) { } fecha(); };
    $('#fsim').onclick = function () {
      ativarFace(pin).then(function () { try { localStorage.removeItem('fte.kek'); } catch (x) { } fecha(); toast('Face ID ativado ✔'); })
        .catch(function (e) { fecha(); toast(e && e.message === 'sem-prf' ? 'Este iPhone ainda não permite (precisa iOS 18 ou mais novo)' : 'Face ID não ativado'); });
    };
  }

  /* ---------- roteamento ---------- */
  function rota() { return location.hash.replace(/^#\/?/, '').split('/'); }
  function iniciar() {
    var r = rota();
    if (r[0] === 'v' && r[1] && r[2]) return modoLink(r[1], r[2]);
    MODO = 'admin';
    try { var k = localStorage.getItem('fte.kek'); if (k) KEK = b64d(k); } catch (e) { }
    if (KEK) return carregarAdmin(false);
    telaPin();
  }

  /* ---------- ADMIN ---------- */
  function telaPin(msg) {
    top.hidden = true; $('#banner').hidden = true;
    var temFace = faceSalvo() && faceSuportado();
    app.innerHTML = '<div class="pin"><img src="apple-touch-icon-v2.png" alt="" style="width:84px;height:84px;border-radius:20px"><h1>HR for HR</h1><p class="nota">Acesso restrito</p>' +
      (temFace ? '<button class="btn full" id="face" style="margin-bottom:14px">🙂 Entrar com Face ID</button><p class="nota">ou use a senha</p>' : '') +
      '<input id="pin" type="password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="Senha" aria-label="Senha">' +
      '<div class="erro" id="erro">' + (msg || '') + '</div>' +
      '<label><input type="checkbox" id="lembrar" checked> Lembrar neste aparelho</label>' +
      '<button class="btn full' + (temFace ? ' sec' : '') + '" id="entrar">Entrar</button></div>';
    var erro = function (e) { telaPin(e && e.name === 'OperationError' ? 'Senha incorreta' : 'Sem conexão ou arquivo não encontrado'); };
    var go = function () {
      var pin = $('#pin').value; if (!pin) return;
      $('#entrar').textContent = 'Abrindo…';
      entrarComSenha(pin, $('#lembrar').checked).then(function () { mostrarAdmin(); oferecerFace(pin); }).catch(erro);
    };
    if (temFace) $('#face').addEventListener('click', function () {
      $('#face').textContent = 'Abrindo…';
      senhaPeloRosto().then(function (pin) { return entrarComSenha(pin, false); }).then(function () { mostrarAdmin(); })
        .catch(function (e) {
          if (e && e.name === 'OperationError') { try { localStorage.removeItem(FKEY); } catch (x) { } return telaPin('A senha mudou. Digite a nova e ative o Face ID de novo.'); }
          telaPin('Face ID cancelado ou indisponível. Use a senha.');
        });
    });
    $('#entrar').addEventListener('click', go);
    $('#pin').addEventListener('keydown', function (e) { if (e.key === 'Enter') go(); });
    if (!temFace) setTimeout(function () { var p = $('#pin'); if (p) p.focus(); }, 50);
  }
  function carregarAdmin(manual) {
    bR.classList.add('gira');
    return baixar('admin').then(function (f) { return abrir(f, KEK); }).then(function (d) {
      var mudou = !ADM || ADM.atualizadoEm !== d.atualizadoEm; ADM = d; mostrarAdmin();
      if (manual) toast(mudou ? 'Dados atualizados ✔' : 'Já está na versão mais recente');
    }).catch(function (e) {
      if (ADM) { toast('Sem conexão — mostrando dados salvos'); return mostrarAdmin(); }
      try { localStorage.removeItem('fte.kek'); } catch (x) { } KEK = null; telaPin(e && e.name === 'OperationError' ? 'Dados novos exigem a senha de novo' : 'Sem conexão');
    }).then(function () { bR.classList.remove('gira'); });
  }
  function mostrarAdmin() {
    top.hidden = false; bR.hidden = false; bX.hidden = false; $('#banner').hidden = !ADM.ficticio;
    var r = rota();
    if (r[0] === 'e') { var e = ADM.empresas.filter(function (x) { return x.id === r[1]; })[0]; if (e) return telaEmpresa(e, true); }
    telaHome();
  }
  function link(id) { return location.href.split('#')[0] + '#/v/' + id + '/' + ADM.chaves[id]; }

  /* ---------- ATUALIZAR DADOS (no PC): lê o HR_for_HR.html, calcula como o painel e gera os .enc ---------- */
  var NOMES_GRUPO = { 'Sodexo': 'Sodexo', 'TopService': 'Top Service', 'Sapore': 'Sapore' };
  function slugify(s) { return s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''); }
  function titulo(s) { return s.toLowerCase().replace(/(^|\s)(\S)/g, function (m, a, b) { return a + b.toUpperCase(); }).replace(/\b(Ltda|S\.?a\.?|S\/a|Sa|Me|Eireli|Coop)\b\.?/gi, '').replace(/\s+/g, ' ').trim(); }
  function montarDados(D) {
    var r1 = function (x) { return Math.round(x * 10) / 10; };
    var st = function (pct, real, meta, pend) { return pend ? 'pendente' : real <= 0 ? 'sem movimento' : meta == null ? 'sem meta' : pct >= 100 ? 'estouro' : pct >= 90 ? 'atenção' : 'dentro'; };
    var grp = function (t) { return (t.grupo && t.grupo !== 'Transporte') ? t.grupo : t.empresa; };
    var nomeDe = function (g) {
      if (NOMES_GRUPO[g]) return NOMES_GRUPO[g];
      var sg = slugify(titulo(g)), p1 = sg.split('-')[0];
      var ant = (ADM.empresas || []).filter(function (e) { return e.id === sg || e.id.split('-')[0] === p1; })[0];
      return ant ? ant.nome : titulo(g);
    };
    function soma(ts, keys) {
      var cm = ts.filter(function (t) { return t.meta != null && !t.pend && t.real > 0; });
      var real = r1(ts.reduce(function (s, t) { return s + (t.real || 0); }, 0)), proj = r1(ts.reduce(function (s, t) { return s + (t.proj || 0); }, 0));
      var meta = cm.length ? cm.reduce(function (s, t) { return s + t.meta; }, 0) : null, pm = cm.reduce(function (s, t) { return s + t.proj; }, 0), pct = meta ? r1(pm / meta * 100) : null;
      var fte = ts.reduce(function (s, t) { return s + (t.fte || 0); }, 0), mf = ts.filter(function (t) { return t.metaFte != null; });
      var diario = null;
      keys.forEach(function (k) { var s = D.series[k]; if (!s) return; if (!diario) diario = s.map(function (p) { return { d: p.data.slice(8, 10), real: null, esp: 0 }; });
        s.forEach(function (p, i) { diario[i].esp = r1(diario[i].esp + (p.esp || 0)); if (p.real != null) diario[i].real = r1((diario[i].real || 0) + p.real); }); });
      if (!diario) diario = D.series.TOTAL.map(function (p) { return { d: p.data.slice(8, 10), real: null, esp: 0 }; });
      return { real: real, proj: proj, meta: meta, pct: pct, status: st(pct, real, meta, ts.every(function (t) { return t.pend; })), fte: fte, metaFte: mf.length ? mf.reduce(function (s, t) { return s + t.metaFte; }, 0) : null, diario: diario };
    }
    var G = {}; D.tab.forEach(function (t) { (G[grp(t)] = G[grp(t)] || []).push(t); });
    var empresas = Object.keys(G).map(function (g) {
      var ts = G[g], nome = nomeDe(g), o = soma(ts, ts.map(function (t) { return t.contrato; }));
      o.id = slugify(nome); o.nome = nome;
      o.contratos = ts.map(function (t) { return { contrato: t.contrato, objeto: t.objeto, real: t.real, proj: t.proj, meta: t.meta, pct: t.pct, status: t.pend ? 'pendente' : t.status, fte: t.fte, metaFte: t.metaFte }; });
      return o;
    });
    return { ym: D.ym, corte: D.cutoff, fteH: D.fteH, total: soma(D.tab, ['TOTAL']), empresas: empresas };
  }
  function lerPainel(arquivo, aviso) {
    return new Promise(function (ok, falha) {
      var url = URL.createObjectURL(arquivo), fr = document.createElement('iframe');
      fr.style.cssText = 'position:fixed;left:-3000px;top:0;width:1280px;height:800px;border:0'; fr.src = url; document.body.appendChild(fr);
      var ult = '', estavel = 0, t0 = Date.now(), fim = function (e, v) { clearInterval(iv); fr.remove(); URL.revokeObjectURL(url); e ? falha(e) : ok(v); }, aberto = false;
      var iv = setInterval(function () {
        try {
          var w = fr.contentWindow; if (Date.now() - t0 > 90000) return fim(new Error('tempo'));
          if (!aberto && w.__central && w.__central.openPanel) { w.__central.openPanel('hht'); aberto = true; aviso('Calculando o painel FTE/HHT…'); return; }
          if (!aberto) return;
          var fs = w.document.querySelectorAll('iframe');
          // o painel primeiro mostra os dados embutidos e depois recalcula pela planilha: espera estabilizar
          for (var i = 0; i < fs.length; i++) { var D = null; try { D = fs[i].contentWindow.eval('typeof D!=="undefined"&&D&&D.tab&&D.series?D:null'); } catch (e) { }
            if (D) { var sig = D.ym + D.cutoff + D.totProj + D.tab.length;
              if (sig === ult) estavel++; else { estavel = 0; ult = sig; }
              if (estavel >= 5 && Date.now() - t0 > 8000) return fim(null, JSON.parse(JSON.stringify({ ym: D.ym, cutoff: D.cutoff, fteH: D.fteH, tab: D.tab, series: D.series })));
              return; } }
        } catch (e) { }
      }, 700);
    });
  }
  // zip simples (sem compressão) para baixar todos os arquivos de uma vez
  var CRC = (function () { var t = []; for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  function crc32(u) { var c = 0xFFFFFFFF; for (var i = 0; i < u.length; i++) c = CRC[(c ^ u[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  function zip(arqs) {
    var partes = [], cent = [], off = 0, enc = new TextEncoder();
    arqs.forEach(function (a) {
      var nome = enc.encode(a.nome), dados = enc.encode(a.texto), crc = crc32(dados), h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint32(14, crc, true); h.setUint32(18, dados.length, true); h.setUint32(22, dados.length, true); h.setUint16(26, nome.length, true);
      partes.push(h, nome, dados);
      var c = new DataView(new ArrayBuffer(46)); c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint32(16, crc, true); c.setUint32(20, dados.length, true); c.setUint32(24, dados.length, true); c.setUint16(28, nome.length, true); c.setUint32(42, off, true);
      cent.push(c, nome); off += 30 + nome.length + dados.length;
    });
    var tam = cent.reduce(function (s, x) { return s + x.byteLength; }, 0), e = new DataView(new ArrayBuffer(22));
    e.setUint32(0, 0x06054b50, true); e.setUint16(8, arqs.length, true); e.setUint16(10, arqs.length, true); e.setUint32(12, tam, true); e.setUint32(16, off, true);
    return new Blob(partes.concat(cent, [e]), { type: 'application/zip' });
  }
  function cifrar(obj, raw) {
    var iv = rnd(12);
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']).then(function (k) { return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, new TextEncoder().encode(JSON.stringify(obj))); })
      .then(function (ct) { return { v: 1, iv: b64e(iv), ct: b64e(new Uint8Array(ct)) }; });
  }
  function telaAtualizar() {
    var sh = $('#sheet'); sh.hidden = false;
    sh.innerHTML = '<div class="box"><h3>🔄 Atualizar dados</h3><p class="sub2">Use no computador. Escolha o arquivo <b>HR_for_HR.html</b> mais recente (o mesmo que abre o painel). O app calcula igual ao painel, sem nomes de pessoas, e baixa um .zip com os arquivos cifrados para subir no GitHub.</p>' +
      '<input type="file" id="arq" accept=".html,text/html"><div class="nota" id="pas" style="margin-top:10px"></div>' +
      '<div class="btns"><button class="btn" id="ger" disabled>Gerar arquivos</button><button class="btn sec" id="fch">Fechar</button></div></div>';
    var aviso = function (t) { $('#pas').innerHTML = t; }, arq = null;
    $('#fch').onclick = function () { sh.hidden = true; sh.innerHTML = ''; };
    $('#arq').onchange = function (e) { arq = e.target.files[0]; $('#ger').disabled = !arq; aviso(arq ? 'Arquivo: ' + esc(arq.name) : ''); };
    $('#ger').onclick = function () {
      $('#ger').disabled = true; aviso('Abrindo o painel… (pode levar até 1 minuto)');
      lerPainel(arq, aviso).then(function (D) {
        var novo = montarDados(D), base = { ficticio: false, atualizadoEm: new Date().toISOString(), ym: novo.ym, corte: novo.corte, fteH: novo.fteH };
        var chaves = {}, arqs = [], p = Promise.resolve();
        novo.empresas.forEach(function (e) {
          var raw = ADM.chaves[e.id] ? b64ud(ADM.chaves[e.id]) : rnd(32); chaves[e.id] = ADM.chaves[e.id] || b64e(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          p = p.then(function () { return cifrar(Object.assign({ tipo: 'empresa', empresa: e }, base), raw).then(function (f) { arqs.push({ nome: e.id + '.enc', texto: JSON.stringify(f) }); }); });
        });
        var rawT = b64ud(ADM.chaves.total); chaves.total = ADM.chaves.total;
        p = p.then(function () { return cifrar(Object.assign({ tipo: 'total', total: novo.total, empresas: novo.empresas.map(function (e) { var c = Object.assign({}, e); delete c.contratos; delete c.diario; return c; }) }, base), rawT); })
          .then(function (f) { arqs.push({ nome: 'total.enc', texto: JSON.stringify(f) }); return baixar('admin'); })
          .then(function (atual) {
            var adm = Object.assign({ tipo: 'admin', total: novo.total, empresas: novo.empresas, chaves: chaves }, base); if (ADM.painelChave) adm.painelChave = ADM.painelChave;
            return cifrar(adm, KEK).then(function (f) { f.salt = atual.salt; f.iter = atual.iter; arqs.push({ nome: 'admin.enc', texto: JSON.stringify(f) }); });
          })
          .then(function () {
            var a = document.createElement('a'); a.href = URL.createObjectURL(zip(arqs)); a.download = 'hr-for-hr-dados-' + novo.corte + '.zip'; document.body.appendChild(a); a.click(); a.remove();
            var t = novo.total;
            aviso('<b>Pronto.</b> Posição até ' + dtBR(novo.corte) + ': HHT projetado ' + nf(t.proj) + ' para meta ' + nf(t.meta) + ' (' + nf(t.pct, 1) + '%), ' + novo.empresas.length + ' empresas.<br>Confira se bate com o painel e suba os arquivos do .zip na pasta <b>d</b> do GitHub.');
          });
        return p;
      }).catch(function (e) { $('#ger').disabled = false; aviso('Não consegui ler o painel (' + esc(e && e.message || e) + '). Confira se é o HR_for_HR.html certo e tente no Chrome ou Edge.'); });
    };
  }

  /* ---------- todos os painéis (cópia do HR for HR sem nomes, cifrada) ---------- */
  var PAINEL_URL = null;
  function abrirPaineis() {
    var b = $('#todos'); if (b) b.textContent = 'Abrindo… (primeira vez demora um pouco)';
    var pronto = PAINEL_URL ? Promise.resolve(PAINEL_URL) : baixar('painel').then(function (f) {
      return crypto.subtle.importKey('raw', b64ud(ADM.painelChave), 'AES-GCM', false, ['decrypt'])
        .then(function (k) { return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(f.iv) }, k, b64d(f.ct)); });
    }).then(function (buf) {
      return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).blob();
    }).then(function (bl) { PAINEL_URL = URL.createObjectURL(new Blob([bl], { type: 'text/html' })); return PAINEL_URL; });
    pronto.then(function (u) {
      if (b) b.textContent = '📚 Todos os painéis HR for HR';
      var ov = document.createElement('div'); ov.className = 'paineis';
      ov.innerHTML = '<button class="fechar" aria-label="Voltar">‹ FTE</button><iframe src="' + u + '" title="Painéis HR for HR"></iframe>';
      document.body.appendChild(ov); ov.querySelector('.fechar').onclick = function () { ov.remove(); };
    }).catch(function () { if (b) b.textContent = '📚 Todos os painéis HR for HR'; toast('Não consegui abrir os painéis. Verifique a conexão.'); });
  }

  /* ---------- componentes visuais ---------- */
  var ICO = { estouro: '▲', 'atenção': '●', dentro: '✓' };
  var CURTO = { estouro: 'acima', 'atenção': 'atenção', dentro: 'dentro' };
  function pill(st, curto) { var c = cor(st); return '<span class="pill ' + c + '"><i>' + (ICO[st] || '–') + '</i>' + esc(curto ? (CURTO[st] || st) : stTxt(st)) + '</span>'; }
  // barra de progresso até a meta: trilho até 120%, marca em 100%
  function bullet(pct, st) {
    if (pct == null) return '<div class="bul vazia"><span>sem meta</span></div>';
    var w = Math.max(0, Math.min(pct, 120)) / 120 * 100, m = 100 / 120 * 100;
    return '<div class="bul" role="img" aria-label="' + nf(pct, 1) + '% da meta"><b class="' + cor(st) + '" style="width:' + w.toFixed(1) + '%"></b><i style="left:' + m.toFixed(1) + '%"></i></div>';
  }
  function diasRest(dia) { return dia.filter(function (p) { return p.real == null; }).length; }
  function compacto(v) { return Math.abs(v) >= 10000 ? nf(v / 1000, 0) + ' mil' : nf(v); }
  // acumulado do mês: realizado (linha cheia), projeção (tracejada) e meta (referência)
  function acumulado(o) {
    var dia = o.diario || [], n = dia.length; if (!n) return '';
    var ult = -1, acc = 0, real = [], espRest = 0;
    dia.forEach(function (p, i) { if (p.real != null) { acc += p.real; ult = i; } real.push(p.real != null ? acc : null); if (p.real == null) espRest += p.esp; });
    var fator = espRest > 0 ? Math.max(0, o.proj - acc) / espRest : 0, proj = [], pa = acc;
    dia.forEach(function (p, i) { if (i < ult) proj.push(null); else if (i === ult) proj.push(acc); else { pa += p.esp * fator; proj.push(pa); } });
    if (ult < 0) { pa = 0; proj = dia.map(function (p) { pa += p.esp * fator; return pa; }); }
    var W = 340, H = 190, L = 34, R = 10, T = 14, B = 22, topo = Math.max(o.proj, o.meta || 0, acc) * 1.08 || 1;
    var x = function (i) { return L + (W - L - R) * (n === 1 ? 0 : i / (n - 1)); }, y = function (v) { return T + (H - T - B) * (1 - v / topo); };
    var s = '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" data-tip="acc" role="img" aria-label="HHT acumulado no mês">';
    [0, .25, .5, .75, 1].forEach(function (f) { var v = topo / 1.08 * f, yy = y(v); s += '<line class="grid" x1="' + L + '" x2="' + (W - R) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '"/><text x="' + (L - 4) + '" y="' + (yy + 3).toFixed(1) + '" text-anchor="end">' + compacto(v) + '</text>'; });
    if (o.meta) { var ym = y(o.meta); s += '<line class="ref" x1="' + L + '" x2="' + (W - R) + '" y1="' + ym.toFixed(1) + '" y2="' + ym.toFixed(1) + '"/><text class="reft" x="' + (L + 4) + '" y="' + (ym - 4).toFixed(1) + '">meta ' + nf(o.meta) + '</text>'; }
    var path = function (arr) { var d = '', on = false; arr.forEach(function (v, i) { if (v == null) { on = false; return; } d += (on ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(v).toFixed(1); on = true; }); return d; };
    s += '<path class="proj" d="' + path(proj) + '"/><path class="real" d="' + path(real) + '"/>';
    if (ult >= 0) s += '<circle class="dot" cx="' + x(ult).toFixed(1) + '" cy="' + y(acc).toFixed(1) + '" r="4.5"/>';
    s += '<circle class="dot pj" cx="' + x(n - 1).toFixed(1) + '" cy="' + y(o.proj).toFixed(1) + '" r="4.5"/>';
    [0, Math.floor((n - 1) / 2), n - 1].forEach(function (i) { s += '<text x="' + x(i).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle">' + dia[i].d + '</text>'; });
    s += '<line class="cur" x1="0" x2="0" y1="' + T + '" y2="' + (H - B) + '" style="display:none"/><rect class="hit" x="' + L + '" y="0" width="' + (W - L - R) + '" height="' + H + '"/></svg>';
    var dados = dia.map(function (p, i) { return { d: p.d, r: real[i], p: proj[i] }; });
    return { svg: s, dados: dados, x0: L, x1: W - R, W: W };
  }
  function diario(o) {
    var dia = o.diario || [], n = dia.length; if (!n) return null;
    var W = 340, H = 160, L = 34, R = 10, T = 10, B = 22, cw = (W - L - R) / n, bw = Math.min(cw - 2, 24);
    var topo = Math.max.apply(null, dia.map(function (p) { return Math.max(p.esp, p.real || 0); })) * 1.12 || 1;
    var y = function (v) { return T + (H - T - B) * (1 - v / topo); };
    var s = '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" data-tip="dia" role="img" aria-label="HHT por dia">';
    [0, .5, 1].forEach(function (f) { var v = topo / 1.12 * f, yy = y(v); s += '<line class="grid" x1="' + L + '" x2="' + (W - R) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '"/><text x="' + (L - 4) + '" y="' + (yy + 3).toFixed(1) + '" text-anchor="end">' + compacto(v) + '</text>'; });
    var pts = [];
    dia.forEach(function (p, i) {
      var cx = L + i * cw + cw / 2;
      if (p.real != null && p.real > 0) { var yy = y(p.real), h = H - B - yy, r = Math.min(4, h, bw / 2); s += '<path class="bar' + (p.real > p.esp * 1.05 ? ' alto' : '') + '" d="M' + (cx - bw / 2).toFixed(1) + ',' + (H - B) + 'V' + (yy + r).toFixed(1) + 'Q' + (cx - bw / 2).toFixed(1) + ',' + yy.toFixed(1) + ' ' + (cx - bw / 2 + r).toFixed(1) + ',' + yy.toFixed(1) + 'H' + (cx + bw / 2 - r).toFixed(1) + 'Q' + (cx + bw / 2).toFixed(1) + ',' + yy.toFixed(1) + ' ' + (cx + bw / 2).toFixed(1) + ',' + (yy + r).toFixed(1) + 'V' + (H - B) + 'Z"/>'; }
      pts.push(cx.toFixed(1) + ',' + y(p.esp).toFixed(1));
      if (i % 5 === 0 || i === n - 1) s += '<text x="' + cx.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle">' + p.d + '</text>';
    });
    s += '<polyline class="esp" points="' + pts.join(' ') + '"/><line class="cur" x1="0" x2="0" y1="' + T + '" y2="' + (H - B) + '" style="display:none"/><rect class="hit" x="' + L + '" y="0" width="' + (W - L - R) + '" height="' + H + '"/></svg>';
    return { svg: s, dados: dia, x0: L, x1: W - R, W: W };
  }
  // dica ao tocar/arrastar no gráfico
  function ligarDicas(raiz, mapa) {
    var tip = $('#tip'); if (!tip) { tip = document.createElement('div'); tip.id = 'tip'; tip.className = 'tip'; document.body.appendChild(tip); }
    raiz.querySelectorAll('svg[data-tip]').forEach(function (sv) {
      var g = mapa[sv.getAttribute('data-tip')]; if (!g) return; var cur = sv.querySelector('.cur'), n = g.dados.length;
      var mostra = function (ev) {
        var r = sv.getBoundingClientRect(), px = (ev.touches ? ev.touches[0].clientX : ev.clientX), vx = (px - r.left) / r.width * g.W;
        var i = Math.round((vx - g.x0) / (g.x1 - g.x0) * (n - (g.tipo === 'dia' ? 0 : 1)) - (g.tipo === 'dia' ? .5 : 0)); i = Math.max(0, Math.min(n - 1, i));
        var p = g.dados[i], cx = g.tipo === 'dia' ? g.x0 + (i + .5) * (g.x1 - g.x0) / n : g.x0 + (g.x1 - g.x0) * i / (n - 1);
        cur.setAttribute('x1', cx); cur.setAttribute('x2', cx); cur.style.display = '';
        tip.innerHTML = g.tipo === 'dia' ? '<b>Dia ' + p.d + '</b><br>Realizado: ' + (p.real == null ? '—' : nf(p.real) + ' h') + '<br>Esperado: ' + nf(p.esp) + ' h'
          : '<b>Até o dia ' + p.d + '</b><br>' + (p.r != null ? 'Realizado: ' + nf(p.r) + ' h' : 'Projeção: ' + nf(p.p) + ' h');
        tip.hidden = false; var tx = Math.min(window.innerWidth - tip.offsetWidth - 8, Math.max(8, r.left + cx / g.W * r.width - tip.offsetWidth / 2));
        tip.style.left = tx + 'px'; tip.style.top = (r.top + window.scrollY - tip.offsetHeight - 6) + 'px';
      };
      var some = function () { cur.style.display = 'none'; tip.hidden = true; };
      sv.addEventListener('pointermove', mostra); sv.addEventListener('pointerdown', mostra); sv.addEventListener('touchmove', mostra, { passive: true });
      sv.addEventListener('pointerleave', some); sv.addEventListener('touchend', function () { setTimeout(some, 1600); });
    });
  }
  function situacao(o) {
    var dia = o.diario || [], rest = diasRest(dia), espRest = dia.reduce(function (s, p) { return s + (p.real == null ? p.esp : 0); }, 0);
    if (o.meta == null) return '<p class="nota">Este contrato não tem meta cadastrada. Projeção do mês: <b>' + nf(o.proj) + ' HHT</b>.</p>';
    var saldo = o.meta - o.real, fte = ADM ? ADM.fteH : VIEW.fteH, margem = o.meta - o.proj;
    var h = '<div class="sit"><div><span>Realizado até agora</span><b>' + nf(o.real) + ' h</b></div><div><span>Saldo até a meta</span><b>' + (saldo >= 0 ? nf(saldo) + ' h' : 'meta já passou') + '</b></div><div><span>Dias restantes</span><b>' + rest + '</b></div></div>';
    if (rest > 0 && espRest > 0) {
      var ritmo = saldo / espRest * 100;
      h += '<p class="nota">' + (margem < 0
        ? 'No ritmo atual, o mês fecha <b>' + nf(-margem) + ' HHT acima</b> da meta (≈ ' + nf(-margem / fte, 1) + ' FTE). Para fechar dentro, os próximos dias precisam usar no máximo <b>' + nf(Math.max(0, ritmo), 0) + '% do esperado</b> (≈ ' + nf(Math.max(0, saldo) / rest) + ' h por dia).'
        : 'No ritmo atual, sobra uma folga de <b>' + nf(margem) + ' HHT</b> (≈ ' + nf(margem / fte, 1) + ' FTE). Dá para usar até <b>' + nf(ritmo, 0) + '% do esperado</b> nos próximos dias sem passar da meta.') + '</p>';
    } else h += '<p class="nota">' + (margem < 0 ? 'Fechou <b>' + nf(-margem) + ' HHT acima</b> da meta.' : 'Fechou dentro da meta, com folga de <b>' + nf(margem) + ' HHT</b>.') + '</p>';
    return h;
  }
  function linhaEmpresa(e, admin) {
    return '<div class="emp2" ' + (admin ? 'data-e="' + e.id + '"' : '') + ' data-st="' + esc(e.status) + '"><div class="l1"><span class="t">' + esc(e.nome) + '</span>' + pill(e.status) + '<span class="pc">' + (e.pct == null ? '' : nf(e.pct, 1) + '%') + '</span></div>' +
      bullet(e.pct, e.status) + '<div class="l3">HHT ' + nf(e.proj) + ' de ' + nf(e.meta) + ' · FTE ' + nf(e.fte, 1) + ' de ' + nf(e.metaFte, 1) + '</div>' +
      (admin ? '<button class="go" data-s="' + e.id + '" aria-label="Enviar para ' + esc(e.nome) + '">📤</button>' : '') + '</div>';
  }
  function filtros(lista) {
    var g = [['todas', 'Todas'], ['estouro', 'Acima'], ['atenção', 'Atenção'], ['dentro', 'Dentro'], ['outros', 'Sem meta']];
    return '<div class="chips" role="tablist">' + g.map(function (x, i) {
      var q = lista.filter(function (e) { return x[0] === 'todas' || (x[0] === 'outros' ? ['estouro', 'atenção', 'dentro'].indexOf(e.status) < 0 : e.status === x[0]); }).length;
      return q || i === 0 ? '<button class="chip' + (i ? '' : ' on') + '" data-f="' + x[0] + '">' + x[1] + ' <small>' + q + '</small></button>' : '';
    }).join('') + '</div>';
  }
  function ligarFiltros(raiz) {
    raiz.querySelectorAll('.chip').forEach(function (c) { c.addEventListener('click', function () {
      raiz.querySelectorAll('.chip').forEach(function (x) { x.classList.toggle('on', x === c); });
      var f = c.getAttribute('data-f');
      raiz.querySelectorAll('.emp2').forEach(function (r) { var st = r.getAttribute('data-st'); r.hidden = !(f === 'todas' || (f === 'outros' ? ['estouro', 'atenção', 'dentro'].indexOf(st) < 0 : st === f)); });
    }); });
  }
  function ordenar(l) { return l.slice().sort(function (a, b) { return (b.pct == null ? -1 : b.pct) - (a.pct == null ? -1 : a.pct); }); }

  /* ---------- telas ---------- */
  function telaHome() {
    var t = ADM.total; elT.textContent = 'HR for HR · FTE / HHT'; elS.textContent = atualizadoTxt(ADM); bV.hidden = true;
    var ordem = ordenar(ADM.empresas), g = acumulado(t);
    app.innerHTML = resumo(t, 'Todas as empresas', mesAno(ADM.ym)) +
      '<section class="card"><h2>HHT acumulado no mês</h2>' + g.svg + legendaAcc() + '</section>' +
      '<section class="card"><div class="hd"><h2>Empresas</h2><span class="dica">% da meta · traço = 100%</span></div>' + filtros(ordem) + ordem.map(function (e) { return linhaEmpresa(e, true); }).join('') + '</section>' +
      '<div class="acoes"><button class="btn" data-s="total">📤 Enviar total aos gestores</button>' + (ADM.painelChave ? '<button class="btn sec" id="todos">📚 Todos os painéis HR for HR</button>' : '') + '<button class="btn sec" id="atu">🔄 Atualizar dados (no computador)</button></div>' +
      '<p class="rodape">Toque numa empresa para ver o detalhe. Toque ou arraste nos gráficos para ver os valores.</p>';
    g.tipo = 'acc'; ligarDicas(app, { acc: g }); ligarFiltros(app);
    app.querySelectorAll('.emp2[data-e]').forEach(function (el) { el.addEventListener('click', function (ev) { if (ev.target.closest('.go')) return; location.hash = '#/e/' + el.getAttribute('data-e'); }); });
    app.querySelectorAll('[data-s]').forEach(function (el) { el.addEventListener('click', function () { envio(el.getAttribute('data-s')); }); });
    var tp = $('#todos'); if (tp) tp.addEventListener('click', abrirPaineis);
    $('#atu').addEventListener('click', telaAtualizar);
    window.scrollTo(0, 0);
  }
  function resumo(o, nome, quando) {
    return '<section class="card res"><div class="rt"><div><div class="q">' + esc(quando || '') + '</div><div class="nm">' + esc(nome) + '</div></div>' + pill(o.status) + '</div>' +
      '<div class="big"><div><span>HHT projetado</span><b>' + nf(o.proj) + '</b><small>meta ' + nf(o.meta) + '</small></div><div><span>% da meta</span><b class="' + cor(o.status) + '">' + (o.pct == null ? '–' : nf(o.pct, 1) + '%') + '</b></div><div><span>FTE projetado</span><b>' + nf(o.fte, 1) + '</b><small>meta ' + nf(o.metaFte, 1) + '</small></div></div>' +
      bullet(o.pct, o.status) + '<div class="esc"><span>0%</span><span style="left:' + (100 / 1.2).toFixed(1) + '%">100%</span><span style="left:100%">120%</span></div>' + situacao(o) + '</section>';
  }
  function legendaAcc() { return '<div class="leg"><span><b class="ln"></b>realizado</span><span><b class="ln pj"></b>projeção</span><span><b class="ln rf"></b>meta</span></div>'; }
  function telaTotal() { location.hash = '#/'; }
  function telaEmpresa(e, admin) {
    elT.textContent = e.nome; bV.hidden = !admin; bV.onclick = function () { location.hash = '#/'; };
    app.innerHTML = detalhe(e, e.nome, e.contratos) + (admin ? '<div class="acoes"><button class="btn" id="env">📤 Enviar para o responsável</button><button class="btn sec" id="cp">🔗 Copiar link</button></div>' : '');
    ligarDetalhe(e);
    if (admin) { $('#env').addEventListener('click', function () { envio(e.id); }); $('#cp').addEventListener('click', function () { copiar(link(e.id)); }); }
    window.scrollTo(0, 0);
  }
  var _graf = {};
  function detalhe(o, nome, contratos) {
    var a = acumulado(o), d = diario(o); a.tipo = 'acc'; if (d) d.tipo = 'dia'; _graf = { acc: a, dia: d };
    var h = resumo(o, nome, mesAno((ADM || VIEW).ym)) +
      '<section class="card"><h2>HHT acumulado no mês</h2>' + a.svg + legendaAcc() + '</section>' +
      (d ? '<section class="card"><h2>HHT por dia</h2>' + d.svg + '<div class="leg"><span><b class="sq"></b>realizado</span><span><b class="sq alto"></b>acima do esperado (+5%)</span><span><b class="ln es"></b>esperado</span></div></section>' : '');
    if (contratos && contratos.length) {
      h += '<section class="card"><h2>Contratos</h2>' + contratos.map(function (c) {
        return '<div class="emp2"><div class="l1"><span class="t">' + esc(c.objeto || c.contrato) + '</span>' + pill(c.status) + '<span class="pc">' + (c.pct == null ? '' : nf(c.pct, 1) + '%') + '</span></div>' + bullet(c.pct, c.status) +
          '<div class="l3">' + esc(c.contrato) + ' · HHT ' + nf(c.proj) + ' de ' + nf(c.meta) + ' · FTE ' + nf(c.fte, 1) + ' de ' + nf(c.metaFte, 1) + '</div></div>';
      }).join('') + '</section>';
    }
    return h;
  }
  function ligarDetalhe() { ligarDicas(app, _graf); }

  /* ---------- LINK: o que a empresa (ou o gestor) vê ---------- */
  var VIEW = null;
  function modoLink(id, chave) {
    MODO = 'link'; top.hidden = false; bR.hidden = true; bX.hidden = true; bV.hidden = true; elS.textContent = '';
    app.innerHTML = '<div class="vazio">Abrindo…</div>';
    baixar(id).then(function (f) { return abrir(f, b64ud(chave)); }).then(function (d) {
      VIEW = d; $('#banner').hidden = !d.ficticio; elS.textContent = atualizadoTxt(d);
      if (d.tipo === 'empresa') { elT.textContent = d.empresa.nome; app.innerHTML = detalhe(d.empresa, d.empresa.nome, d.empresa.contratos) + '<p class="rodape">HR for HR · FTE/HHT</p>'; ligarDetalhe(); }
      else {
        elT.textContent = 'FTE / HHT · Total'; var g = acumulado(d.total); g.tipo = 'acc'; var ord = ordenar(d.empresas);
        app.innerHTML = resumo(d.total, 'Todas as empresas', mesAno(d.ym)) + '<section class="card"><h2>HHT acumulado no mês</h2>' + g.svg + legendaAcc() + '</section>' +
          '<section class="card"><div class="hd"><h2>Empresas</h2><span class="dica">% da meta · traço = 100%</span></div>' + filtros(ord) + ord.map(function (e) { return linhaEmpresa(e, false); }).join('') + '</section><p class="rodape">HR for HR · FTE/HHT</p>';
        ligarDicas(app, { acc: g }); ligarFiltros(app);
      }
    }).catch(function () { elT.textContent = 'FTE / HHT'; app.innerHTML = '<div class="vazio">Link inválido ou desatualizado.<br>Peça um novo link a quem enviou.</div>'; });
  }

  /* ---------- eventos globais ---------- */
  bR.addEventListener('click', function () { if (MODO === 'admin' && KEK) carregarAdmin(true); });
  bX.addEventListener('click', function () { try { localStorage.removeItem('fte.kek'); } catch (e) { } KEK = null; ADM = null; location.hash = '#/'; telaPin(); });
  window.addEventListener('hashchange', function () { if (MODO === 'admin' && ADM) mostrarAdmin(); else iniciar(); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden && MODO === 'admin' && KEK && ADM) carregarAdmin(false); });
  try { if ('serviceWorker' in navigator && location.protocol !== 'file:') navigator.serviceWorker.register('sw.js').catch(function () { }); } catch (e) { }
  if (location.protocol === 'file:') {
    var sc = document.createElement('script'); sc.src = 'data.js'; sc.onload = iniciar; sc.onerror = iniciar; document.head.appendChild(sc);
  } else iniciar();
})();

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

  function telaHome() {
    var t = ADM.total; elT.textContent = '📊 FTE / HHT'; elS.textContent = atualizadoTxt(ADM); bV.hidden = true;
    var ordem = ADM.empresas.slice().sort(function (a, b) { return (b.pct == null ? -1 : b.pct) - (a.pct == null ? -1 : a.pct); });
    var acima = ordem.filter(function (e) { return e.status === 'estouro'; }).length;
    var lista = ordem.map(function (e) {
      return '<div class="emp ' + cor(e.status) + '"><div class="en nm" data-e="' + e.id + '"><span class="luz ' + cor(e.status) + '"></span><span class="t">' + esc(e.nome) + '</span></div>' +
        '<div class="ed">' + nf(e.pct, 1) + '%</div><button class="go" data-s="' + e.id + '" aria-label="Enviar">📤</button>' +
        '<div class="ev nm" data-e="' + e.id + '">FTE <b>' + nf(e.fte, 1) + '</b>/' + nf(e.metaFte, 1) + ' · HHT ' + nf(e.proj) + '/' + nf(e.meta) + '</div></div>';
    }).join('');
    app.innerHTML =
      '<section class="card hero"><div class="tt"><b>' + mesAno(ADM.ym) + '</b><span>projeção do mês</span></div><div class="dg">' +
      '<div><div class="l">FTE</div><div class="n">' + nf(t.fte, 1) + '</div><div class="s">meta ' + nf(t.metaFte, 1) + ' · ' + sinal(t.proj / t.meta * 100 - 100) + '</div></div>' +
      '<div><div class="l">HHT</div><div class="n">' + nf(t.proj) + '</div><div class="s">meta ' + nf(t.meta) + '</div></div>' +
      '<div><div class="l">Acima da meta</div><div class="n">' + acima + '<small>/' + ordem.length + '</small></div><div class="s">empresas</div></div></div>' +
      '<div class="btns"><button class="btn sec" data-s="total">📤 Enviar total (gestor)</button><button class="btn sec" data-t="1">Ver total</button></div>' + (ADM.painelChave ? '<button class="btn full" id="todos" style="margin-top:10px">📚 Todos os painéis HR for HR</button>' : '') + '</section>' +
      '<section class="card"><h2>Por empresa · maior % da meta primeiro</h2>' + lista + '</section>' +
      '<p class="rodape">Toque na empresa para ver o detalhe, ou em 📤 para enviar só os números dela.</p>';
    app.querySelectorAll('[data-e]').forEach(function (el) { el.addEventListener('click', function () { location.hash = '#/e/' + el.getAttribute('data-e'); }); });
    app.querySelectorAll('[data-s]').forEach(function (el) { el.addEventListener('click', function () { envio(el.getAttribute('data-s')); }); });
    var vt = app.querySelector('[data-t]'); if (vt) vt.addEventListener('click', function () { telaTotal(); });
    var tp = $('#todos'); if (tp) tp.addEventListener('click', abrirPaineis);
    window.scrollTo(0, 0);
  }
  function telaTotal() {
    elT.textContent = 'Total · todas as empresas'; bV.hidden = false; bV.onclick = function () { telaHome(); };
    app.innerHTML = detalhe(ADM.total, 'Total geral', null) + '<div class="btns"><button class="btn wa" id="envT">📤 Enviar total</button></div>';
    $('#envT').addEventListener('click', function () { envio('total'); }); window.scrollTo(0, 0);
  }
  function telaEmpresa(e, admin) {
    elT.textContent = e.nome; bV.hidden = !admin; bV.onclick = function () { location.hash = '#/'; };
    app.innerHTML = detalhe(e, e.nome, e.contratos) + (admin ? '<div class="btns"><button class="btn wa" id="env">📤 Enviar para ' + esc(e.nome.split(' ')[0]) + '</button><button class="btn sec" id="cp">🔗 Copiar link</button></div>' : '');
    if (admin) { $('#env').addEventListener('click', function () { envio(e.id); }); $('#cp').addEventListener('click', function () { copiar(link(e.id)); }); }
    window.scrollTo(0, 0);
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

  /* ---------- detalhe (serve para admin e para quem recebe o link) ---------- */
  function detalhe(o, nome, contratos) {
    var luz = cor(o.status), margem = o.meta == null ? null : o.meta - o.proj;
    var h = '<div class="kpis">' +
      '<div class="card kpi"><div class="l">FTE projetado</div><div class="n">' + nf(o.fte, 1) + '</div><div class="s">meta ' + nf(o.metaFte, 1) + '</div></div>' +
      '<div class="card kpi"><div class="l">HHT projetado</div><div class="n">' + nf(o.proj) + '</div><div class="s">meta ' + nf(o.meta) + '</div></div>' +
      '<div class="card kpi ' + luz + '"><div class="l">% da meta</div><div class="n" style="color:var(--c)">' + nf(o.pct, 1) + '%</div><div class="s"><span class="luz ' + luz + '"></span> ' + stTxt(o.status) + '</div></div></div>' +
      '<section class="card"><h2>Situação</h2><p class="nota">Realizado até agora: <b>' + nf(o.real) + ' HHT</b>. Projeção para o fim do mês: <b>' + nf(o.proj) + ' HHT</b> (' + nf(o.fte, 1) + ' FTE) para uma meta de ' + nf(o.meta) + ' HHT. ' +
      (margem == null ? 'Sem meta cadastrada.' : margem < 0 ? 'Projeção <b>' + nf(-margem) + ' HHT acima</b> da meta (≈ ' + nf(-margem / (ADM ? ADM.fteH : VIEW.fteH), 1) + ' FTE).' : 'Folga de <b>' + nf(margem) + ' HHT</b> até a meta.') + '</p></section>' +
      '<section class="card"><h2>HHT por dia · mês</h2>' + grafico(o.diario) + '<div class="leg"><span><b></b>realizado</span><span><i></i>esperado</span></div></section>';
    if (contratos && contratos.length > 1) {
      h += '<section class="card"><h2>Contratos</h2>' + contratos.map(function (c) {
        return '<div class="ct ' + cor(c.status) + '"><div><b>' + esc(c.objeto || c.contrato) + '</b><div class="m">' + esc(c.contrato) + ' · HHT ' + nf(c.proj) + '/' + nf(c.meta) + ' · FTE ' + nf(c.fte, 1) + '/' + nf(c.metaFte, 1) + '</div></div><div class="p">' + nf(c.pct, 1) + '%</div></div>';
      }).join('') + '</section>';
    }
    return h;
  }
  function grafico(dia) {
    var W = 340, H = 170, L = 4, R = 4, T = 10, B = 20, n = dia.length, cw = (W - L - R) / n, bw = cw * 0.66;
    var topo = Math.max.apply(null, dia.map(function (p) { return Math.max(p.esp, p.real || 0); })) * 1.1 || 1;
    function y(v) { return T + (H - T - B) * (1 - v / topo); }
    var s = '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="HHT por dia">', pts = [];
    dia.forEach(function (p, i) {
      var x = L + i * cw + (cw - bw) / 2;
      if (p.real != null) s += '<rect x="' + x.toFixed(1) + '" y="' + y(p.real).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + (H - B - y(p.real)).toFixed(1) + '" rx="2" fill="#00a651"/>';
      pts.push((L + i * cw + cw / 2).toFixed(1) + ',' + y(p.esp).toFixed(1));
      if (i % 5 === 0 || i === n - 1) s += '<text x="' + (L + i * cw + cw / 2).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle">' + p.d + '</text>';
    });
    return s + '<polyline points="' + pts.join(' ') + '" fill="none" stroke="var(--mut)" stroke-width="1.4" stroke-dasharray="4 3"/></svg>';
  }

  /* ---------- envio: WhatsApp / e-mail ---------- */
  function contatos() { try { return JSON.parse(localStorage.getItem('fte.contatos') || '{}'); } catch (e) { return {}; } }
  function salvaContato(id, tel, mail) { var c = contatos(); c[id] = { tel: tel, mail: mail }; try { localStorage.setItem('fte.contatos', JSON.stringify(c)); } catch (e) { } }
  function mensagem(id) {
    var o = id === 'total' ? ADM.total : ADM.empresas.filter(function (x) { return x.id === id; })[0];
    var nome = id === 'total' ? 'Resumo geral' : o.nome;
    var margem = o.meta == null ? 0 : o.meta - o.proj;
    return 'Olá! Segue o acompanhamento de FTE/HHT — ' + nome + ' — ' + mesAno(ADM.ym) + ' (posição até ' + dtBR(ADM.corte) + ').\n\n' +
      '• FTE projetado: ' + nf(o.fte, 1) + ' (meta ' + nf(o.metaFte, 1) + ')\n' +
      '• HHT projetado: ' + nf(o.proj) + ' (meta ' + nf(o.meta) + ') — ' + nf(o.pct, 1) + '% da meta\n' +
      '• Situação: ' + stTxt(o.status) + (margem < 0 ? ' (' + nf(-margem) + ' HHT acima)' : '') + '\n\n' +
      'Detalhe dia a dia: ' + link(id);
  }
  function envio(id) {
    var nome = id === 'total' ? 'Total (gestor)' : ADM.empresas.filter(function (x) { return x.id === id; })[0].nome;
    var c = contatos()[id] || { tel: '', mail: '' };
    var sh = $('#sheet'); sh.hidden = false;
    sh.innerHTML = '<div class="box"><h3>📤 Enviar — ' + esc(nome) + '</h3><p class="sub2">Só vai o que é desta ' + (id === 'total' ? 'visão' : 'empresa') + '. O link abre uma página só com esses números.</p>' +
      '<label>WhatsApp (com DDD)</label><input id="tel" type="tel" inputmode="tel" placeholder="13 99999-0000" value="' + esc(c.tel) + '">' +
      '<label>' + (id === 'total' ? 'E-mails dos gestores (separe por vírgula)' : 'E-mail do responsável') + '</label><input id="mail" type="text" inputmode="email" autocapitalize="off" placeholder="' + (id === 'total' ? 'gestor1@usiminas.com, gestor2@usiminas.com' : 'nome@empresa.com.br') + '" value="' + esc(c.mail) + '">' +
      '<label>Mensagem (pode editar)</label><textarea id="msg">' + esc(mensagem(id)) + '</textarea>' +
      '<div class="btns"><button class="btn wa" id="bwa">WhatsApp</button><button class="btn" id="bml">E-mail</button>' +
      '<button class="btn sec" id="bcp">🔗 Copiar link</button><button class="btn sec" id="bsh">Compartilhar…</button></div>' +
      '<button class="btn sec full" id="bfc" style="margin-top:10px">Fechar</button></div>';
    var fecha = function () { sh.hidden = true; sh.innerHTML = ''; };
    sh.onclick = function (e) { if (e.target === sh) fecha(); };
    $('#bfc').onclick = fecha;
    var guarda = function () { salvaContato(id, $('#tel').value, $('#mail').value); };
    $('#bwa').onclick = function () {
      guarda(); var d = $('#tel').value.replace(/\D/g, ''); if (d && d.length <= 11) d = '55' + d;
      window.open('https://wa.me/' + d + '?text=' + encodeURIComponent($('#msg').value), '_blank');
    };
    $('#bml').onclick = function () {
      guarda(); location.href = 'mailto:' + $('#mail').value.split(/[,;\s]+/).filter(Boolean).map(encodeURIComponent).join(',') + '?subject=' + encodeURIComponent('FTE/HHT — ' + nome + ' — ' + mesAno(ADM.ym)) + '&body=' + encodeURIComponent($('#msg').value);
    };
    $('#bcp').onclick = function () { copiar(link(id)); };
    $('#bsh').onclick = function () { if (navigator.share) navigator.share({ title: 'FTE/HHT — ' + nome, text: $('#msg').value }).catch(function () { }); else copiar($('#msg').value); };
  }
  function copiar(t) {
    var ok = function () { toast('Copiado ✔'); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(ok, function () { toast('Não consegui copiar'); });
    else { var a = document.createElement('textarea'); a.value = t; document.body.appendChild(a); a.select(); try { document.execCommand('copy'); ok(); } catch (e) { toast('Não consegui copiar'); } a.remove(); }
  }

  /* ---------- LINK: o que a empresa (ou o gestor) vê ---------- */
  var VIEW = null;
  function modoLink(id, chave) {
    MODO = 'link'; top.hidden = false; bR.hidden = true; bX.hidden = true; bV.hidden = true; elS.textContent = '';
    app.innerHTML = '<div class="vazio">Abrindo…</div>';
    baixar(id).then(function (f) { return abrir(f, b64ud(chave)); }).then(function (d) {
      VIEW = d; $('#banner').hidden = !d.ficticio; elS.textContent = atualizadoTxt(d);
      if (d.tipo === 'empresa') { elT.textContent = d.empresa.nome; app.innerHTML = detalhe(d.empresa, d.empresa.nome, d.empresa.contratos) + '<p class="rodape">FTE/HHT · ' + mesAno(d.ym) + '</p>'; }
      else {
        elT.textContent = 'FTE / HHT · Total';
        var ord = d.empresas.slice().sort(function (a, b) { return (b.pct == null ? -1 : b.pct) - (a.pct == null ? -1 : a.pct); });
        app.innerHTML = detalhe(d.total, 'Total', null) + '<section class="card"><h2>Por empresa</h2>' + ord.map(function (e) {
          return '<div class="emp ' + cor(e.status) + '"><div class="en"><span class="luz ' + cor(e.status) + '"></span><span class="t">' + esc(e.nome) + '</span></div><div class="ed">' + nf(e.pct, 1) + '%</div><span></span>' +
            '<div class="ev">FTE <b>' + nf(e.fte, 1) + '</b>/' + nf(e.metaFte, 1) + ' · HHT ' + nf(e.proj) + '/' + nf(e.meta) + '</div></div>';
        }).join('') + '</section><p class="rodape">FTE/HHT · ' + mesAno(d.ym) + '</p>';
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

/* SiteHızı Kale — iki adımlı doğrulama giriş ekranı */
(function(){
  var c=document.getElementById('code'),f=document.getElementById('f'),sw=document.getElementById('sw'),go=document.getElementById('go'),backup=false;
  function mode(b){backup=b;c.value='';c.classList.toggle('backup',b);c.inputMode=b?'text':'numeric';c.placeholder=b?'XXXXXXXXXX':'000000';
    document.getElementById('lbl').textContent=b?'Yedek kod':'Doğrulama kodu';
    document.getElementById('lead').textContent=b?'2FA kurulurken kaydettiğiniz 10 karakterlik yedek kodlardan birini girin. Her yedek kod yalnız bir kez kullanılır.':'Telefonunuzdaki doğrulama uygulamasını (Google Authenticator, Authy, 1Password…) açın ve bu site için görünen 6 haneli kodu girin.';
    document.getElementById('hint').textContent=b?'Büyük/küçük harf fark etmez.':'Kod her 30 saniyede bir yenilenir. Bu sayfa 5 dakika geçerlidir.';
    sw.textContent=b?'Doğrulama uygulamasındaki kodu kullan':'Telefonum yanımda değil, yedek kod kullan';c.focus();}
  sw.addEventListener('click',function(){mode(!backup);});
  c.addEventListener('input',function(){
    if(!backup){var d=c.value.replace(/\D/g,'').slice(0,6);if(d!==c.value)c.value=d;if(d.length===6&&!go.disabled){go.disabled=true;go.textContent='Doğrulanıyor…';f.submit();}}
    else c.value=c.value.replace(/[^0-9a-fA-F]/g,'').slice(0,10).toUpperCase();
  });
  f.addEventListener('submit',function(){go.disabled=true;go.textContent='Doğrulanıyor…';});
})();

/* SiteHızı Kale yönetim ekranları: data-gh-copy düğmeleri */
document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-gh-copy]');
    if (!b) return;
    var t = document.getElementById(b.getAttribute('data-gh-copy')).textContent.replace(/ {2,}/g, '\n');
    navigator.clipboard && navigator.clipboard.writeText(t).then(function () { var o = b.textContent; b.textContent = 'Kopyalandı'; setTimeout(function () { b.textContent = o; }, 1500); });
});

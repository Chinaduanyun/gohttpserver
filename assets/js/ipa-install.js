/* iOS .ipa install page.
 *
 * Replaces ua-parser.min.js: the only thing that library was used for on this
 * page was "is this iOS / Android", which navigator.userAgent answers directly.
 */
(function () {
  'use strict';

  var ua = navigator.userAgent || '';
  var plistLink = document.body.dataset.plistLink || '';

  function show(id) {
    var node = document.getElementById(id);
    if (node) { node.hidden = false; }
  }

  var isAndroid = /android/i.test(ua);
  // iPadOS 13+ reports a desktop Safari UA, hence the touch-points probe.
  var isIOS = /iphone|ipad|ipod/i.test(ua) ||
    (/macintosh/i.test(ua) && typeof navigator.maxTouchPoints === 'number' && navigator.maxTouchPoints > 1);
  var isWeChat = /micromessenger/i.test(ua);

  if (!plistLink) {
    show('browser');
    return;
  }

  // Concatenated raw, exactly as before: iOS expects the manifest URL as-is and
  // the server never puts a query string on it.
  var installURL = 'itms-services://?action=download-manifest&url=' + plistLink;
  var link = document.getElementById('itms-link');
  if (link) { link.href = installURL; }

  if (isWeChat) {
    // WeChat's in-app browser can follow itms-services these days; if it does
    // not, the wx.png hint tells the user to reopen the page in Safari.
    show('safari');
    show('wechat');
    location.href = installURL;
  } else if (isAndroid) {
    show('android');
  } else if (isIOS) {
    show('safari');
    location.href = installURL;
  } else {
    show('browser');
  }
})();

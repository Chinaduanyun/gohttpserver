/* Standalone video page behaviour. Loaded with `defer`, so the DOM is ready. */
(function () {
  'use strict';

  var video = document.getElementById('video-player');
  if (!video) { return; }

  /* The page lives at  <prefix>/-/video-player/<path/to/file>, so both the
   * media URL and the "back to directory" link can be derived from the current
   * location. Deriving instead of trusting the template value is what keeps the
   * page correct when the server runs behind a sub path (--prefix /files):
   * the URL the template builds server side does not carry the prefix. */
  var ROUTE = '/-/video-player';
  var pathname = location.pathname;
  var at = pathname.indexOf(ROUTE + '/');

  if (at >= 0) {
    var prefix = pathname.slice(0, at);
    var rel = pathname.slice(at + ROUTE.length);          // "/dir/clip.mp4"
    var fileURL = prefix + rel;
    var dirURL = prefix + rel.slice(0, rel.lastIndexOf('/') + 1);

    var source = video.querySelector('source');
    if (source && source.getAttribute('src') !== fileURL) {
      source.setAttribute('src', fileURL);
      video.load();
    }
    var back = document.querySelector('.back');
    if (back) { back.setAttribute('href', dirURL); }
    Array.prototype.forEach.call(document.querySelectorAll('a[href$="?download=true"]'), function (a) {
      a.setAttribute('href', fileURL + '?download=true');
    });
  }

  video.focus();

  // Small conveniences that cost nothing and make the page usable with a
  // keyboard: space / arrows / f for fullscreen / m for mute.
  document.addEventListener('keydown', function (ev) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) { return; }
    switch (ev.key) {
      case ' ':
      case 'k':
        ev.preventDefault();
        if (video.paused) { video.play(); } else { video.pause(); }
        break;
      case 'ArrowRight':
        ev.preventDefault();
        video.currentTime += 5;
        break;
      case 'ArrowLeft':
        ev.preventDefault();
        video.currentTime -= 5;
        break;
      case 'm':
        video.muted = !video.muted;
        break;
      case 'f':
        if (document.fullscreenElement) { document.exitFullscreen(); }
        else if (video.requestFullscreen) { video.requestFullscreen(); }
        break;
    }
  });
})();

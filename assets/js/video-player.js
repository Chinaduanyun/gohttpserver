/* Standalone video page behaviour. Loaded with `defer`, so the DOM is ready. */
(function () {
  'use strict';

  var video = document.getElementById('video-player');
  if (!video) { return; }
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

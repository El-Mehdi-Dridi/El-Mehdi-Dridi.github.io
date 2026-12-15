(() => {
  'use strict';

  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  let reduceMotion = motionQuery.matches;
  const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  const root = document.documentElement;

  /* ----------------------------------------------------------------------
     Reading progress bar (posts only)
     ---------------------------------------------------------------------- */
  const readingProgress = () => {
    const content = document.querySelector('main > article[data-toc] > .content');
    if (!content) return;

    const bar = document.createElement('div');
    bar.id = 'reading-progress';
    bar.setAttribute('aria-hidden', 'true');
    document.body.appendChild(bar);

    let queued = false;
    const update = () => {
      queued = false;
      const rect = content.getBoundingClientRect();
      const total = rect.height - window.innerHeight;
      const ratio = total <= 0 ? 1 : Math.min(1, Math.max(0, -rect.top / total));
      bar.style.transform = `scaleX(${ratio})`;
    };
    const request = () => {
      if (!queued) {
        queued = true;
        requestAnimationFrame(update);
      }
    };

    window.addEventListener('scroll', request, { passive: true });
    window.addEventListener('resize', request);
    update();
  };

  /* ----------------------------------------------------------------------
     Back-to-top progress ring: a conic accent ring around Chirpy's own
     button, filled by overall page scroll. Purely decorative (::after).
     ---------------------------------------------------------------------- */
  const backToTopRing = () => {
    const btn = document.getElementById('back-to-top');
    if (!btn) return;

    let queued = false;
    const update = () => {
      queued = false;
      const h = document.documentElement;
      const total = h.scrollHeight - h.clientHeight;
      const ratio = total <= 0 ? 0 : Math.min(1, Math.max(0, h.scrollTop / total));
      btn.style.setProperty('--btp', ratio.toFixed(4));
    };
    const request = () => {
      if (!queued) {
        queued = true;
        requestAnimationFrame(update);
      }
    };
    window.addEventListener('scroll', request, { passive: true });
    window.addEventListener('resize', request);
    update();
  };

  /* ----------------------------------------------------------------------
     Scroll / load reveal with stagger. Cards, right-panel widgets and the
     post header fade up as they enter the viewport; items that are already
     on screen at load animate in a short cascade.
     ---------------------------------------------------------------------- */
  const reveal = () => {
    if (reduceMotion || !('IntersectionObserver' in window)) return;
    root.classList.add('js-reveal');

    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          io.unobserve(entry.target);
        }
      }
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });

    const stagger = (nodes) => {
      let i = 0;
      nodes.forEach((el) => {
        if (el.dataset.reveal !== undefined) return;
        el.dataset.reveal = '';
        // cap the stagger so late items don't lag noticeably
        el.style.setProperty('--reveal-i', Math.min(i, 7));
        i += 1;
        io.observe(el);
      });
    };

    stagger(document.querySelectorAll('#post-list .card-wrapper'));
    stagger(document.querySelectorAll('.access > section'));
    stagger(document.querySelectorAll('#related-posts .card-wrapper'));

    const header = document.querySelector('main > article[data-toc] > header');
    if (header) {
      header.dataset.reveal = '';
      header.classList.add('reveal-head');
      requestAnimationFrame(() => header.classList.add('is-visible'));
    }

    // infinite-scroll / home appends new cards into #post-list
    const list = document.getElementById('post-list');
    if (list && 'MutationObserver' in window) {
      new MutationObserver(() => {
        stagger(list.querySelectorAll('.card-wrapper'));
      }).observe(list, { childList: true, subtree: true });
    }
  };

  /* ----------------------------------------------------------------------
     Typewriter caret on the tagline (once per session)
     ---------------------------------------------------------------------- */
  const typewriter = () => {
    const el = document.querySelector('.site-subtitle');
    if (!el || reduceMotion) return;

    const text = el.textContent.trim();
    if (!text) return;

    try {
      if (sessionStorage.getItem('dyn-tagline-typed')) return;
      sessionStorage.setItem('dyn-tagline-typed', '1');
    } catch (_) {
      // storage unavailable: type on every page load
    }

    let i = 0;
    el.textContent = '';
    el.classList.add('is-typing');

    const step = () => {
      i += 1;
      el.textContent = text.slice(0, i);
      if (i < text.length) {
        setTimeout(step, 55 + Math.random() * 45);
      } else {
        el.classList.remove('is-typing');
      }
    };
    setTimeout(step, 300);
  };

  /* ----------------------------------------------------------------------
     Cursor spotlight on cards (fine pointers only)
     ---------------------------------------------------------------------- */
  const cardSpotlight = () => {
    if (reduceMotion || !finePointer) return;

    document.addEventListener('pointermove', (e) => {
      if (!(e.target instanceof Element)) return;
      const card = e.target.closest('.card-wrapper');
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty('--spot-x', `${e.clientX - r.left}px`);
      card.style.setProperty('--spot-y', `${e.clientY - r.top}px`);
    }, { passive: true });
  };

  /* ----------------------------------------------------------------------
     Wallpaper parallax: the fixed backdrop drifts up slightly slower than
     the page, read through a CSS variable the backdrop transform consumes.
     ---------------------------------------------------------------------- */
  const wallpaperParallax = () => {
    if (reduceMotion) return;

    let queued = false;
    const update = () => {
      queued = false;
      // backdrop is scaled 1.14 with -8% inset, so a modest shift stays covered
      const shift = Math.min(window.scrollY * 0.06, 60);
      root.style.setProperty('--ds-wall-shift', `${-shift}px`);
    };
    const request = () => {
      if (!queued) {
        queued = true;
        requestAnimationFrame(update);
      }
    };
    window.addEventListener('scroll', request, { passive: true });
    update();
  };

  /* ----------------------------------------------------------------------
     Count-up for the tag-count chips on the Tags page, when they scroll in.
     ---------------------------------------------------------------------- */
  const countUp = () => {
    const chips = document.querySelectorAll('#tags .tag span');
    if (!chips.length) return;

    const run = (el) => {
      const target = parseInt(el.textContent.trim(), 10);
      if (!Number.isFinite(target) || reduceMotion || target <= 1) return;
      const dur = 650;
      const start = performance.now();
      el.textContent = '0';
      const tick = (now) => {
        const p = Math.min(1, (now - start) / dur);
        // easeOutCubic
        const eased = 1 - Math.pow(1 - p, 3);
        el.textContent = Math.round(eased * target).toString();
        if (p < 1) requestAnimationFrame(tick);
        else el.textContent = target.toString();
      };
      requestAnimationFrame(tick);
    };

    if (reduceMotion || !('IntersectionObserver' in window)) return;
    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          run(entry.target);
          io.unobserve(entry.target);
        }
      }
    }, { threshold: 1 });
    chips.forEach((c) => io.observe(c));
  };

  /* ----------------------------------------------------------------------
     React to a live change of the motion preference.
     ---------------------------------------------------------------------- */
  const watchMotion = () => {
    const handler = () => {
      reduceMotion = motionQuery.matches;
      if (reduceMotion) {
        root.style.setProperty('--ds-wall-shift', '0px');
      }
    };
    if (motionQuery.addEventListener) motionQuery.addEventListener('change', handler);
    else if (motionQuery.addListener) motionQuery.addListener(handler);
  };

  const init = () => {
    root.classList.add('js-loaded');
    readingProgress();
    backToTopRing();
    reveal();
    typewriter();
    cardSpotlight();
    wallpaperParallax();
    countUp();
    watchMotion();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

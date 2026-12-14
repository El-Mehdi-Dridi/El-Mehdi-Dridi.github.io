(() => {
  'use strict';

  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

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

  const scrollReveal = () => {
    if (reduceMotion || !('IntersectionObserver' in window)) return;
    document.documentElement.classList.add('js-reveal');

    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          io.unobserve(entry.target);
        }
      }
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });

    const observe = (scope) => {
      scope.querySelectorAll('.card-wrapper:not([data-reveal])').forEach((el) => {
        el.dataset.reveal = '';
        io.observe(el);
      });
    };

    observe(document);

    const list = document.getElementById('post-list');
    if (list && 'MutationObserver' in window) {
      new MutationObserver(() => observe(list)).observe(list, { childList: true, subtree: true });
    }
  };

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

  const init = () => {
    readingProgress();
    scrollReveal();
    typewriter();
    cardSpotlight();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

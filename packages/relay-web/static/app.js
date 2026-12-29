// relay-web: progressive enhancement only. Every page works without this.
(() => {
  "use strict";

  // Theme toggle: the form posts to /theme without JS; here we flip the class
  // and set the same cookie without a round trip.
  for (const form of document.querySelectorAll("form[data-theme-toggle]")) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const root = document.documentElement;
      const dark = !root.classList.contains("dark");
      root.classList.toggle("dark", dark);
      document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", dark ? "dark" : "light");
      const secure = location.protocol === "https:" ? "; Secure" : "";
      document.cookie = `theme=${dark ? "dark" : "light"}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
      const button = form.querySelector("button[name=mode]");
      if (button) button.value = dark ? "light" : "dark";
    });
  }

  // An image that fails to load (a dead favicon or profile picture) gives way
  // to the initial rendered next to it.
  const fallback = (img) => {
    img.hidden = true;
    if (img.nextElementSibling) img.nextElementSibling.hidden = false;
  };
  for (const img of document.querySelectorAll("img[data-fallback]")) {
    if (img.complete && img.naturalWidth === 0 && img.src) fallback(img);
    else img.addEventListener("error", () => fallback(img), { once: true });
  }

  // Chapter times play the issue from there. Without JS they jump to the
  // player.
  const player = document.querySelector("audio[data-player]");
  if (player) {
    for (const link of document.querySelectorAll("a[data-seek]")) {
      link.addEventListener("click", (e) => {
        e.preventDefault();
        player.currentTime = Number(link.dataset.seek);
        player.play().catch(() => {});
        player.scrollIntoView({ block: "nearest", behavior: "smooth" });
      });
    }
  }

  // /wot: look up the key of a NIP-07 extension. Some add window.nostr after
  // the page's own scripts have run, so look again for a few seconds.
  const nip07 = document.querySelector("button[data-nip07]");
  if (nip07) {
    let tries = 0;
    const find = () => {
      if (window.nostr?.getPublicKey) nip07.hidden = false;
      else if (++tries < 10) setTimeout(find, 400);
    };
    find();
    nip07.addEventListener("click", async () => {
      try {
        nip07.form.elements.key.value = await window.nostr.getPublicKey();
        nip07.form.requestSubmit();
      } catch {
        // Refused in the extension: the field is still there to type in.
      }
    });
  }

  // Copy buttons are hidden until there's a clipboard to copy to.
  if (navigator.clipboard) {
    for (const button of document.querySelectorAll("button[data-copy]")) {
      button.hidden = false;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(button.dataset.copy);
          const label = button.textContent;
          button.textContent = "Copied";
          setTimeout(() => (button.textContent = label), 1500);
        } catch {
          // Clipboard refused (permissions): leave the text selectable.
        }
      });
    }
  }
})();

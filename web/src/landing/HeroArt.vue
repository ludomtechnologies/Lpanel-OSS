<template>
  <svg class="hero-art" viewBox="0 0 600 440" fill="none" aria-hidden="true" focusable="false">
    <defs>
      <linearGradient id="server-top" x1="205" y1="130" x2="420" y2="260" gradientUnits="userSpaceOnUse">
        <stop stop-color="var(--art-light)" />
        <stop offset=".54" stop-color="var(--art-mid)" />
        <stop offset="1" stop-color="var(--brand-red)" />
      </linearGradient>
      <linearGradient id="server-left" x1="166" y1="220" x2="344" y2="263" gradientUnits="userSpaceOnUse">
        <stop stop-color="var(--brand-red)" />
        <stop offset="1" stop-color="var(--art-deep)" />
      </linearGradient>
      <linearGradient id="server-right" x1="336" y1="275" x2="480" y2="182" gradientUnits="userSpaceOnUse">
        <stop stop-color="var(--art-deep)" />
        <stop offset="1" stop-color="var(--art-deep)" stop-opacity=".9" />
      </linearGradient>
      <linearGradient id="server-shadow" x1="300" y1="230" x2="321" y2="415" gradientUnits="userSpaceOnUse">
        <stop stop-color="var(--art-deep)" stop-opacity=".44" />
        <stop offset="1" stop-color="var(--art-deep)" stop-opacity="0" />
      </linearGradient>
      <linearGradient id="server-shield" x1="421" y1="107" x2="475" y2="187" gradientUnits="userSpaceOnUse">
        <stop stop-color="var(--brand-red)" />
        <stop offset="1" stop-color="var(--art-deep)" />
      </linearGradient>
      <g id="server-unit" stroke-linejoin="round">
        <path d="m162 178 163 77 138-82v45l-138 82-163-77z" fill="url(#server-left)" />
        <path d="m325 255 138-82v45l-138 82z" fill="url(#server-right)" />
        <path d="m162 178 138-76 163 71-138 82z" fill="url(#server-top)" stroke="var(--art-light)" stroke-width="1.5" />
        <path d="m176 184 149 70 124-73" stroke="white" stroke-opacity=".6" />
        <path d="m188 204 55 26" stroke="var(--art-light)" stroke-width="3" stroke-linecap="round" />
        <path d="m188 213 35 16" stroke="var(--art-light)" stroke-opacity=".65" stroke-width="3" stroke-linecap="round" />
        <path d="m345 270 38-23m15-9 16-9" stroke="var(--art-mid)" stroke-opacity=".58" stroke-width="3" stroke-linecap="round" />
        <path d="m427 221 2-1m9-5 2-1" stroke="var(--success-bg)" stroke-width="4" stroke-linecap="round" />
      </g>
    </defs>
    <g class="art-grid" stroke="currentColor" stroke-linejoin="round">
      <path d="m62 272 239-132 240 118-222 137z" />
      <path d="m62 295 239-132 240 118-222 137z" />
      <path d="m123 301 237-133m-176 163 236-134m-176 163 237-134M122 239l252 121m-194-153 249 120m-192-151 248 118" />
      <path d="M94 211V147h75m346 181v41h-60M315 101V54h80" stroke-dasharray="4 6" />
      <circle cx="94" cy="147" r="6" fill="currentColor" />
      <circle cx="515" cy="369" r="4" fill="currentColor" />
      <circle cx="395" cy="54" r="4" fill="currentColor" />
    </g>
    <path d="m145 298 137-83 193 85-151 99z" fill="url(#server-shadow)" />
    <use href="#server-unit" y="88" />
    <use href="#server-unit" y="33" />
    <use href="#server-unit" y="-22" />
    <path d="m237 155 64-36 78 34-65 37z" fill="var(--art-light)" fill-opacity=".45" stroke="white" stroke-opacity=".8" stroke-width="1.5" stroke-linejoin="round" />
    <path d="m291 161 17 7 25-14m-48 0 14-8 22 10" stroke="var(--art-deep)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" />
    <g class="art-shield">
      <rect x="405" y="79" width="96" height="96" rx="26" fill="url(#server-shield)" stroke="var(--art-light)" stroke-width="2" transform="rotate(9 453 127)" />
      <path d="M453 101c8 6 13 8 22 10v15c0 15-10 24-22 30-12-6-22-15-22-30v-15c9-2 14-4 22-10Z" stroke="white" stroke-width="3" stroke-linejoin="round" />
      <path d="m443 128 7 7 13-15" stroke="white" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" />
    </g>
    <g class="art-sparks" stroke="currentColor" stroke-width="2" stroke-linecap="round">
      <path d="M139 91v20m-10-10h20M520 203v18m-9-9h18M215 70v10m-5-5h10" />
    </g>
  </svg>
</template>

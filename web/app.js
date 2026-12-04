(() => {
  'use strict';

  const state = {
    homeDir: '',
    container: null,
    scan: null,
    analysis: null,
    largeFiles: [],
    activeTab: 'smart',
    explorerPath: '/',
    explorerData: null,
    smartQuery: '',
    largeQuery: '',
    largeCategory: 'all',
    expandedGroups: new Set(['caches', 'pkg_caches', 'dev_artifacts']),
    selected: new Map(), // path -> { path, name, bytes }
    wasRunning: false,
    pollTimer: null,
    modalAction: null,
  };

  // ==================== FORMATTING HELPERS ====================
  // Note: macOS Storage Settings & diskutil use Base-10 (1 GB = 1,000,000,000 B)!
  // Using Base-10 matches Apple's Storage Settings & diskutil numbers 1-for-1 so there is zero confusion!
  function fmtBytes(bytes) {
    if (bytes == null || isNaN(bytes)) return '0 B';
    const b = Math.max(0, Number(bytes));
    if (b >= 1e12) return (b / 1e12).toFixed(2) + ' TB';
    if (b >= 1e9) return (b / 1e9).toFixed(b >= 10e9 ? 1 : 2) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(b >= 100e6 ? 0 : 1) + ' MB';
    if (b >= 1e3) return Math.round(b / 1e3) + ' KB';
    return b + ' B';
  }

  function fmtCount(n) {
    if (n == null) return '0';
    return Number(n).toLocaleString();
  }

  function fmtAge(unixSec) {
    if (!unixSec || unixSec <= 0) return '—';
    const diffSec = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
    const days = Math.floor(diffSec / 86400);
    if (days === 0) return 'Today';
    if (days === 1) return 'Yesterday';
    if (days < 30) return `${days}d ago`;
    const months = Math.floor(days / 30);
    if (months < 12) return `${months}mo ago`;
    const years = (days / 365).toFixed(1);
    return `${years}y ago`;
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function safetyMeta(safety) {
    switch (safety) {
      case 'safe': return { label: 'Safe Cache', cls: 'safety-safe' };
      case 'recreatable': return { label: 'Reinstallable', cls: 'safety-recreatable' };
      case 'review': return { label: 'Review First', cls: 'safety-review' };
      case 'caution': return { label: 'Inspect Carefully', cls: 'safety-caution' };
      default: return { label: 'Protected', cls: 'safety-protected' };
    }
  }

  function showToast(msg, isError = false) {
    const stack = document.getElementById('toastStack');
    const el = document.createElement('div');
    el.className = 'toast' + (isError ? ' error' : '');
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s';
      setTimeout(() => el.remove(), 260);
    }, 4500);
  }

  // ==================== API CALLS ====================
  async function apiGet(url) {
    const res = await fetch(url);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || res.statusText);
    }
    return res.json();
  }

  async function apiPost(url, body = {}) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || res.statusText);
    }
    return res.json();
  }

  // ==================== POLLING & DATA REFRESH ====================
  async function pollStatus() {
    try {
      const data = await apiGet('/api/status');
      const prog = data.progress;
      if (data.container) {
        state.container = data.container;
        renderAPFSHeader();
      }

      const banner = document.getElementById('scanBanner');
      const rescanBtn = document.getElementById('rescanBtn');
      const rescanBtnText = document.getElementById('rescanBtnText');
      const statusLine = document.getElementById('scanStatusLine');

      if (prog.running) {
        state.wasRunning = true;
        banner.hidden = false;
        rescanBtn.disabled = true;
        rescanBtnText.textContent = 'Scanning…';
        document.getElementById('scanCounters').textContent =
          `${fmtCount(prog.filesScanned)} files · ${fmtCount(prog.dirsScanned)} folders · ${fmtBytes(prog.bytesScanned)} (${(prog.elapsedMs / 1000).toFixed(1)}s)`;
        document.getElementById('scanCurrentPath').textContent = prog.currentPath || '/System/Volumes/Data';
        statusLine.textContent = `Scanning APFS Data volume… ${fmtCount(prog.filesScanned)} files indexed`;
        scheduleNextPoll(450);
      } else {
        banner.hidden = true;
        rescanBtn.disabled = false;
        rescanBtnText.textContent = 'Rescan Disk';

        if (data.hasResult && (!state.scan || state.wasRunning)) {
          state.wasRunning = false;
          await loadFullOverview();
        }
        scheduleNextPoll(4000);
      }
    } catch (err) {
      scheduleNextPoll(3000);
    }
  }

  function scheduleNextPoll(ms) {
    clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(pollStatus, ms);
  }

  async function loadFullOverview(refreshDisk = false) {
    const data = await apiGet('/api/overview' + (refreshDisk ? '?refreshDisk=1' : ''));
    state.homeDir = data.homeDir || '';
    state.container = data.container;
    state.scan = data.scan;
    state.analysis = data.analysis;

    renderAPFSHeader();
    renderStatusSubtitle();
    renderBadges();
    renderSmartCleanup();
    renderXRay();

    if (state.scan) {
      loadExplorerDir(state.explorerPath || '/');
      loadLargeFiles();
    }
  }

  async function loadExplorerDir(targetPath) {
    let resolved = targetPath;
    if (resolved === '~') {
      resolved = state.homeDir || '/';
    } else if (resolved.startsWith('~/') && state.homeDir) {
      resolved = state.homeDir + resolved.slice(1);
    }
    try {
      const tree = await apiGet('/api/tree?path=' + encodeURIComponent(resolved));
      state.explorerPath = tree.path;
      state.explorerData = tree;
      renderExplorer();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadLargeFiles() {
    try {
      const data = await apiGet('/api/large-files');
      state.largeFiles = data.files || [];
      document.getElementById('badgeLarge').textContent = String(state.largeFiles.length);
      renderLargeFiles();
    } catch (_) {}
  }

  // ==================== HEADER & APFS CONTAINER BAR ====================
  function renderStatusSubtitle() {
    const statusLine = document.getElementById('scanStatusLine');
    if (!state.scan) return;
    const sec = (state.scan.durationMs / 1000).toFixed(1);
    statusLine.textContent =
      `Indexed ${fmtCount(state.scan.totalFiles)} files across ${fmtCount(state.scan.totalDirs)} folders (${fmtBytes(state.scan.totalAllocBytes)} on Data volume) in ${sec}s`;
  }

  function renderBadges() {
    if (state.analysis) {
      const reclaim = (state.analysis.safeCleanableBytes || 0) + (state.analysis.reviewCleanableBytes || 0);
      document.getElementById('badgeSmart').textContent = fmtBytes(reclaim);
      document.getElementById('badgeXray').textContent = fmtBytes(state.analysis.totalSystemXRayBytes || 0);
    }
    if (state.scan) {
      document.getElementById('badgeExplorer').textContent = fmtBytes(state.scan.totalAllocBytes);
    }
  }

  function renderAPFSHeader() {
    const c = state.container;
    if (!c) return;

    document.getElementById('containerTag').textContent =
      `${c.containerRef || 'APFS'} · ${c.physicalDisk || 'Internal SSD'}`;
    document.getElementById('diskUsedText').textContent = fmtBytes(c.capacityUsed);
    document.getElementById('diskTotalText').textContent = fmtBytes(c.capacityCeiling);
    document.getElementById('diskFreeText').textContent = fmtBytes(c.capacityFree);

    const pressureBadge = document.getElementById('pressureBadge');
    if (c.usedPercent >= 90) {
      pressureBadge.hidden = false;
      pressureBadge.textContent = `${c.usedPercent.toFixed(1)}% FULL · LOW SPACE`;
    } else {
      pressureBadge.hidden = true;
    }

    // Trash pill
    const trashPill = document.getElementById('trashPill');
    if (c.trashBytes > 1024 * 1024) {
      trashPill.hidden = false;
      document.getElementById('trashSizeText').textContent = fmtBytes(c.trashBytes);
    } else {
      trashPill.hidden = true;
    }

    // Build proportional physical segments
    const ceiling = Math.max(1, c.capacityCeiling);
    const osBootBytes = (c.systemBytes || 0) + (c.prebootBytes || 0) + (c.recoveryBytes || 0) + (c.updateBytes || 0);
    const vmBytes = c.vmBytes || 0;
    const trashBytes = c.trashBytes || 0;

    let cleanableBytes = 0;
    let assetsV2Bytes = 0;
    if (state.analysis) {
      cleanableBytes = (state.analysis.safeCleanableBytes || 0) + (state.analysis.reviewCleanableBytes || 0);
      const av2 = (state.analysis.xray || []).find(x => x.id === 'assets_v2');
      if (av2) assetsV2Bytes = av2.bytes;
    }

    const otherDataBytes = Math.max(0, (c.dataBytes || 0) - cleanableBytes - assetsV2Bytes - trashBytes);

    const segments = [];
    if (otherDataBytes > 0) {
      segments.push({
        label: 'Apps, Projects & Data',
        bytes: otherDataBytes,
        color: '#2563eb',
        action: () => switchTab('explorer'),
      });
    }
    if (cleanableBytes > 0) {
      segments.push({
        label: 'Reclaimable Caches & Bloat',
        bytes: cleanableBytes,
        color: '#f59e0b',
        action: () => switchTab('smart'),
      });
    }
    if (assetsV2Bytes > 0) {
      segments.push({
        label: 'Apple AssetsV2 (Simulators/OS)',
        bytes: assetsV2Bytes,
        color: '#06b6d4',
        action: () => switchTab('xray'),
      });
    }
    if (osBootBytes > 0) {
      segments.push({
        label: 'macOS + Preboot + Recovery',
        bytes: osBootBytes,
        color: '#64748b',
        action: () => switchTab('xray'),
      });
    }
    if (vmBytes > 0) {
      segments.push({
        label: 'VM Swap',
        bytes: vmBytes,
        color: '#ec4899',
        action: () => switchTab('xray'),
      });
    }
    if (trashBytes > 50 * 1024 * 1024) {
      segments.push({
        label: 'In Trash',
        bytes: trashBytes,
        color: '#ea580c',
        action: () => promptEmptyTrash(),
      });
    }
    segments.push({
      label: 'Free Space',
      bytes: c.capacityFree,
      color: '#14b8a6',
      action: null,
    });

    const track = document.getElementById('apfsBarTrack');
    const legend = document.getElementById('apfsLegend');
    track.innerHTML = '';
    legend.innerHTML = '';

    segments.forEach(seg => {
      const pct = Math.max(0.6, (seg.bytes / ceiling) * 100);
      const bar = document.createElement('div');
      bar.className = 'apfs-seg';
      bar.style.width = `${pct}%`;
      bar.style.background = seg.color;
      bar.title = `${seg.label}: ${fmtBytes(seg.bytes)} (${((seg.bytes / ceiling) * 100).toFixed(1)}%)`;
      if (seg.action) bar.addEventListener('click', seg.action);
      track.appendChild(bar);

      const leg = document.createElement('button');
      leg.type = 'button';
      leg.className = 'legend-item';
      leg.innerHTML = `
        <span class="legend-swatch" style="background:${seg.color}"></span>
        <span>${esc(seg.label)}</span>
        <span class="legend-bytes">${fmtBytes(seg.bytes)}</span>
      `;
      if (seg.action) leg.addEventListener('click', seg.action);
      legend.appendChild(leg);
    });
  }

  // ==================== SELECTION MANAGEMENT ====================
  function toggleSelect(path, name, bytes, checked) {
    if (checked) {
      state.selected.set(path, { path, name, bytes: Number(bytes) || 0 });
    } else {
      state.selected.delete(path);
    }
    updateSelectionDock();
  }

  function updateSelectionDock() {
    const dock = document.getElementById('selectionDock');
    if (state.selected.size === 0) {
      dock.hidden = true;
      return;
    }
    // Deduplicate ancestor/descendant bytes in summary
    const allPaths = new Set(state.selected.keys());
    let total = 0;
    let effectiveCount = 0;
    for (const [p, info] of state.selected.entries()) {
      let hasParent = false;
      let curr = p;
      while (true) {
        const slash = curr.lastIndexOf('/');
        if (slash <= 0) break;
        curr = curr.slice(0, slash);
        if (allPaths.has(curr)) {
          hasParent = true;
          break;
        }
      }
      if (!hasParent) {
        total += info.bytes;
        effectiveCount++;
      }
    }
    dock.hidden = false;
    document.getElementById('dockCount').textContent =
      `${effectiveCount} item${effectiveCount === 1 ? '' : 's'} selected`;
    document.getElementById('dockBytes').textContent = fmtBytes(total);
  }

  function syncVisibleCheckboxes() {
    document.querySelectorAll('input.item-checkbox[data-path]').forEach(cb => {
      const p = cb.getAttribute('data-path');
      cb.checked = state.selected.has(p);
      const row = cb.closest('tr');
      if (row) row.classList.toggle('row-selected', cb.checked);
    });
  }

  // ==================== VIEW 1: SMART CLEANUP ====================
  function renderSmartCleanup() {
    const container = document.getElementById('smartGroupsContainer');
    if (!state.analysis || !state.analysis.groups) {
      container.innerHTML = `<div class="empty-state">Scanning disk… Smart cleanup recommendations will appear momentarily.</div>`;
      return;
    }

    const q = state.smartQuery.trim().toLowerCase();
    const groups = state.analysis.groups;
    container.innerHTML = '';

    let renderedAny = false;

    groups.forEach(group => {
      const filteredItems = q
        ? group.items.filter(it =>
            it.name.toLowerCase().includes(q) ||
            it.path.toLowerCase().includes(q) ||
            (it.sublabel || '').toLowerCase().includes(q)
          )
        : group.items;

      if (filteredItems.length === 0) return;
      renderedAny = true;

      const isExpanded = q ? true : state.expandedGroups.has(group.id);
      const sMeta = safetyMeta(group.safety);
      const card = document.createElement('div');
      card.className = 'group-card' + (isExpanded ? ' expanded' : '');

      const removableInGroup = filteredItems.filter(i => i.removable);
      const allGroupSelected = removableInGroup.length > 0 && removableInGroup.every(i => state.selected.has(i.path));

      const rowsHtml = filteredItems.map(it => {
        const isSel = state.selected.has(it.path);
        const pct = group.totalBytes > 0 ? Math.min(100, (it.allocBytes / group.totalBytes) * 100) : 0;
        const sm = safetyMeta(it.safety);
        return `
          <tr class="${isSel ? 'row-selected' : ''}">
            <td class="col-check">
              ${it.removable
                ? `<input type="checkbox" class="item-checkbox" data-path="${esc(it.path)}" data-name="${esc(it.name)}" data-bytes="${it.allocBytes}" ${isSel ? 'checked' : ''} />`
                : `<span class="lock-icon" title="${esc(it.guidance || 'Protected path')}">🔒</span>`
              }
            </td>
            <td>
              <div class="item-main">
                <div class="item-name-row">
                  <span class="item-name">${esc(it.name)}</span>
                  <span class="safety-pill ${sm.cls}">${sm.label}</span>
                </div>
                <span class="item-path">${esc(it.path)}</span>
                ${it.guidance ? `<span class="item-guidance">${esc(it.guidance)}</span>` : ''}
              </div>
            </td>
            <td class="col-share">
              <div class="share-bar-wrap">
                <div class="share-bar-bg"><div class="share-bar-fill" style="width:${pct.toFixed(1)}%"></div></div>
                <span class="share-pct">${pct.toFixed(0)}%</span>
              </div>
            </td>
            <td class="col-size mono-num">${fmtBytes(it.allocBytes)}</td>
            <td class="col-age">${fmtAge(it.modTime)}</td>
            <td class="col-actions">
              ${it.fileCount > 1 ? `<button type="button" class="row-btn" data-explore="${esc(it.path)}">Inspect</button>` : ''}
              <button type="button" class="row-btn" data-reveal="${esc(it.path)}">Finder</button>
            </td>
          </tr>
        `;
      }).join('');

      card.innerHTML = `
        <div class="group-header" data-toggle-group="${esc(group.id)}">
          <div class="group-header-left">
            <span class="group-chevron">▶</span>
            <div>
              <div class="group-title-row">
                <span class="group-title">${esc(group.title)}</span>
                <span class="safety-pill ${sMeta.cls}">${sMeta.label}</span>
                <span class="mono-num" style="color:var(--ink-muted)">${filteredItems.length} items</span>
              </div>
              <p class="group-desc">${esc(group.description)}</p>
            </div>
          </div>
          <div class="group-header-right">
            ${removableInGroup.length > 0 && group.safety !== 'caution'
              ? `<button type="button" class="btn-secondary btn-select-group" data-group-id="${esc(group.id)}">${allGroupSelected ? 'Deselect Group' : 'Select Group'}</button>`
              : ''
            }
            <span class="group-total-bytes">${fmtBytes(group.totalBytes)}</span>
          </div>
        </div>
        <div class="group-body">
          <table class="data-table">
            <thead>
              <tr>
                <th class="col-check"></th>
                <th>Item &amp; Path</th>
                <th class="col-share">Category Share</th>
                <th class="col-size">Physical Size</th>
                <th class="col-age">Last Used</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      `;

      // Group toggle handler
      card.querySelector('[data-toggle-group]').addEventListener('click', e => {
        if (e.target.closest('.btn-select-group')) return;
        if (state.expandedGroups.has(group.id)) {
          state.expandedGroups.delete(group.id);
          card.classList.remove('expanded');
        } else {
          state.expandedGroups.add(group.id);
          card.classList.add('expanded');
        }
      });

      const groupBtn = card.querySelector('.btn-select-group');
      if (groupBtn) {
        groupBtn.addEventListener('click', e => {
          e.stopPropagation();
          const shouldSelect = !removableInGroup.every(i => state.selected.has(i.path));
          removableInGroup.forEach(i => toggleSelect(i.path, i.name, i.allocBytes, shouldSelect));
          renderSmartCleanup();
        });
      }

      container.appendChild(card);
    });

    if (!renderedAny) {
      container.innerHTML = `<div class="empty-state">No cleanup items match "${esc(state.smartQuery)}".</div>`;
    }
  }

  // ==================== VIEW 2: macOS & SYSTEM DATA X-RAY ====================
  function renderXRay() {
    const container = document.getElementById('xrayBucketsContainer');
    if (!state.analysis || !state.analysis.xray) {
      container.innerHTML = `<div class="empty-state">Scanning APFS volumes and System Data…</div>`;
      return;
    }

    container.innerHTML = '';
    state.analysis.xray.forEach(bucket => {
      const statusBadge = (() => {
        switch (bucket.status) {
          case 'protected': return { text: 'Protected OS Core', cls: 'safety-protected' };
          case 'reboot_reclaims': return { text: 'Reclaimed on Reboot', cls: 'safety-recreatable' };
          case 'cleanable': return { text: 'Cleanable in CoreSlice', cls: 'safety-safe' };
          default: return { text: 'Action / System Settings', cls: 'safety-review' };
        }
      })();

      const subHtml = (bucket.subItems && bucket.subItems.length > 0)
        ? `<div class="xray-sublist">
            ${bucket.subItems.map(sub => `
              <div class="xray-subitem">
                <div class="xray-sub-left">
                  ${sub.removable
                    ? `<input type="checkbox" class="item-checkbox" data-path="${esc(sub.path)}" data-name="${esc(sub.name)}" data-bytes="${sub.allocBytes}" ${state.selected.has(sub.path) ? 'checked' : ''} />`
                    : ''
                  }
                  <div style="min-width:0">
                    <div class="xray-sub-name" title="${esc(sub.name)}">${esc(sub.name)}</div>
                    <div class="xray-sub-meta" title="${esc(sub.guidance || sub.path)}">${esc(sub.guidance || sub.path)}</div>
                  </div>
                </div>
                <div style="display:flex;align-items:center;gap:6px;flex-shrink:0">
                  <span class="mono-num">${fmtBytes(sub.allocBytes)}</span>
                  <button type="button" class="row-btn" data-explore="${esc(sub.path)}">Open</button>
                </div>
              </div>
            `).join('')}
          </div>`
        : '';

      const card = document.createElement('div');
      card.className = 'xray-card';
      card.innerHTML = `
        <div class="xray-top">
          <div>
            <div class="xray-tag-row">
              <span class="safety-pill ${statusBadge.cls}">${statusBadge.text}</span>
              <span class="mono-num" style="color:var(--ink-muted)">${esc(bucket.categoryTag)}</span>
            </div>
            <h3 class="xray-title">${esc(bucket.title)}</h3>
          </div>
          <div class="xray-bytes">${fmtBytes(bucket.bytes)}</div>
        </div>
        <p class="xray-summary">${esc(bucket.summary)}</p>
        <div class="xray-hint-box">
          <span>${esc(bucket.actionHint)}</span>
          <div style="display:flex;gap:8px;flex-shrink:0">
            ${bucket.id === 'assets_v2' || bucket.id === 'snapshots_and_protected'
              ? `<button type="button" class="btn-secondary" data-open-apple-storage="1">macOS Storage Settings</button>`
              : ''
            }
            ${bucket.drillPath
              ? `<button type="button" class="btn-secondary" data-explore="${esc(bucket.drillPath)}">Explore Folder →</button>`
              : ''
            }
          </div>
        </div>
        ${subHtml}
      `;
      container.appendChild(card);
    });
  }

  // ==================== VIEW 3: EXPLORER & SQUARIFIED TREEMAP ====================
  function tileColorForEntry(entry) {
    const p = entry.path;
    if (p.includes('/Caches') || p.includes('/.cache') || p.includes('/Logs')) return '#d97706';
    if (p.includes('node_modules') || p.includes('Developer') || p.includes('.nvm') || p.includes('.gemini') || p.includes('.npm') || p.includes('.pub-cache')) return '#7c3aed';
    if (p.startsWith('/System') || p.startsWith('/private') || p.startsWith('/usr')) return '#0891b2';
    if (p.startsWith('/Applications')) return '#2563eb';
    if (entry.kind === 'file') return '#475569';
    return '#1d4ed8';
  }

  // Genuine Squarified Treemap layout (Bruls, Huizing, van Wijk)
  function computeTreemap(items, width, height) {
    const results = [];
    const valid = items.filter(i => i.allocBytes > 0);
    const total = valid.reduce((s, i) => s + i.allocBytes, 0);
    if (total <= 0 || width <= 0 || height <= 0) return results;

    const totalArea = width * height;
    const scaled = valid.map(item => ({
      item,
      area: (item.allocBytes / total) * totalArea,
    }));

    let x = 0, y = 0, w = width, h = height;

    function worstAspect(row, sideLen) {
      if (row.length === 0 || sideLen <= 0) return Infinity;
      let sum = 0, minA = Infinity, maxA = 0;
      for (const r of row) {
        sum += r.area;
        if (r.area < minA) minA = r.area;
        if (r.area > maxA) maxA = r.area;
      }
      const s2 = sum * sum;
      const w2 = sideLen * sideLen;
      return Math.max((w2 * maxA) / s2, s2 / (w2 * minA));
    }

    function layoutRow(row) {
      const sumArea = row.reduce((s, r) => s + r.area, 0);
      if (sumArea <= 0) return;
      if (w >= h) {
        // Vertical column on left of width colW
        const colW = sumArea / h;
        let cy = y;
        for (const r of row) {
          const rh = r.area / colW;
          results.push({ item: r.item, x, y: cy, w: colW, h: rh });
          cy += rh;
        }
        x += colW;
        w -= colW;
      } else {
        // Horizontal bar on top of height rowH
        const rowH = sumArea / w;
        let cx = x;
        for (const r of row) {
          const rw = r.area / rowH;
          results.push({ item: r.item, x: cx, y, w: rw, h: rowH });
          cx += rw;
        }
        y += rowH;
        h -= rowH;
      }
    }

    let currentRow = [];
    for (const node of scaled) {
      if (node.area < 16) continue; // skip sub-4x4px dust
      const shortSide = Math.min(w, h);
      if (currentRow.length === 0) {
        currentRow.push(node);
      } else {
        const curWorst = worstAspect(currentRow, shortSide);
        const nextWorst = worstAspect([...currentRow, node], shortSide);
        if (nextWorst <= curWorst) {
          currentRow.push(node);
        } else {
          layoutRow(currentRow);
          currentRow = [node];
        }
      }
    }
    if (currentRow.length > 0 && w > 0 && h > 0) {
      layoutRow(currentRow);
    }
    return results;
  }

  function renderExplorer() {
    const data = state.explorerData;
    if (!data) return;

    // Up button
    const upBtn = document.getElementById('explorerUpBtn');
    upBtn.disabled = data.path === '/';
    upBtn.onclick = () => {
      if (data.path === '/') return;
      const idx = data.path.lastIndexOf('/');
      const parent = idx <= 0 ? '/' : data.path.slice(0, idx);
      loadExplorerDir(parent);
    };

    // Breadcrumbs
    const bc = document.getElementById('explorerBreadcrumbs');
    bc.innerHTML = '';
    (data.breadcrumbs || []).forEach((c, idx, arr) => {
      if (idx > 0) {
        const sep = document.createElement('span');
        sep.className = 'crumb-sep';
        sep.textContent = '/';
        bc.appendChild(sep);
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      const isLast = idx === arr.length - 1;
      btn.className = 'crumb-btn' + (isLast ? ' current' : '');
      btn.textContent = c.label;
      if (!isLast) {
        btn.addEventListener('click', () => loadExplorerDir(c.path));
      }
      bc.appendChild(btn);
    });

    document.getElementById('explorerCurrentTotal').textContent = fmtBytes(data.allocBytes);

    // Treemap
    renderTreemapStage(data);

    // Table
    const tbody = document.getElementById('explorerTableBody');
    const entries = data.entries || [];
    if (entries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:28px;color:var(--ink-secondary)">${
        data.permDenied
          ? 'macOS restricted read access to this folder (owned by root or protected by TCC Full Disk Access).'
          : 'No sizable files or folders in this directory.'
      }</td></tr>`;
      return;
    }

    const parentTotal = Math.max(1, data.allocBytes);
    tbody.innerHTML = entries.map(ent => {
      const pct = Math.min(100, (ent.allocBytes / parentTotal) * 100);
      const isSel = state.selected.has(ent.path);
      const icon = ent.kind === 'dir' ? '📁' : '📄';
      const showSparse = ent.logicalBytes > ent.allocBytes * 1.35 && ent.logicalBytes - ent.allocBytes > 50 * 1024 * 1024;
      return `
        <tr class="${isSel ? 'row-selected' : ''}">
          <td class="col-check">
            ${ent.removable
              ? `<input type="checkbox" class="item-checkbox" data-path="${esc(ent.path)}" data-name="${esc(ent.name)}" data-bytes="${ent.allocBytes}" ${isSel ? 'checked' : ''} />`
              : `<span class="lock-icon" title="Protected system or anchor directory">🔒</span>`
            }
          </td>
          <td>
            <div class="item-main">
              <div class="item-name-row">
                <span>${icon}</span>
                ${ent.kind === 'dir'
                  ? `<button type="button" class="item-name-link" data-drill="${esc(ent.path)}">${esc(ent.name)}</button>`
                  : `<span class="item-name">${esc(ent.name)}</span>`
                }
                ${ent.permDenied ? `<span class="safety-pill safety-caution">Restricted</span>` : ''}
              </div>
            </div>
          </td>
          <td class="col-share">
            <div class="share-bar-wrap">
              <div class="share-bar-bg"><div class="share-bar-fill" style="width:${pct.toFixed(1)}%;background:${tileColorForEntry(ent)}"></div></div>
              <span class="share-pct">${pct.toFixed(1)}%</span>
            </div>
          </td>
          <td class="col-size mono-num">
            ${fmtBytes(ent.allocBytes)}
            ${showSparse ? `<span class="sparse-hint">(${fmtBytes(ent.logicalBytes)} logical)</span>` : ''}
          </td>
          <td class="col-count mono-num" style="color:var(--ink-secondary)">${ent.kind === 'dir' ? fmtCount(ent.fileCount) : '1'}</td>
          <td class="col-age">${fmtAge(ent.modTime)}</td>
          <td class="col-actions">
            <button type="button" class="row-btn" data-reveal="${esc(ent.path)}">Finder</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  function renderTreemapStage(data) {
    const stage = document.getElementById('treemapStage');
    const hoverInfo = document.getElementById('treemapHoverInfo');
    stage.innerHTML = '';

    const entries = (data.entries || []).slice(0, 28);
    if (entries.length === 0 || data.allocBytes <= 0) {
      stage.innerHTML = `<div style="padding:20px;color:var(--ink-muted);font-size:13px">No block data to visualize in this directory.</div>`;
      return;
    }

    const rect = stage.getBoundingClientRect();
    const width = Math.max(320, rect.width || stage.clientWidth || 960);
    const height = 230;

    const tiles = computeTreemap(entries, width, height);
    const parentTotal = Math.max(1, data.allocBytes);

    tiles.forEach(t => {
      const el = document.createElement('button');
      el.type = 'button';
      el.className = 'tm-tile' + (t.item.kind === 'file' ? ' is-file' : '');
      el.style.left = `${t.x.toFixed(1)}px`;
      el.style.top = `${t.y.toFixed(1)}px`;
      el.style.width = `${Math.max(2, t.w).toFixed(1)}px`;
      el.style.height = `${Math.max(2, t.h).toFixed(1)}px`;
      el.style.background = tileColorForEntry(t.item);

      const pct = ((t.item.allocBytes / parentTotal) * 100).toFixed(1);
      el.title = `${t.item.name} — ${fmtBytes(t.item.allocBytes)} (${pct}%)`;

      if (t.w >= 54 && t.h >= 28) {
        el.innerHTML = `
          <span class="tm-name">${esc(t.item.name)}</span>
          ${t.h >= 44 ? `<span class="tm-size">${fmtBytes(t.item.allocBytes)}</span>` : ''}
        `;
      }

      el.addEventListener('mouseenter', () => {
        hoverInfo.textContent = `${t.item.name} · ${fmtBytes(t.item.allocBytes)} (${pct}%)`;
      });
      if (t.item.kind === 'dir') {
        el.addEventListener('click', () => loadExplorerDir(t.item.path));
      } else {
        el.addEventListener('click', () => revealPath(t.item.path));
      }
      stage.appendChild(el);
    });
  }

  // ==================== VIEW 4: LARGE FILES RADAR ====================
  function renderLargeFiles() {
    const tbody = document.getElementById('largeFilesTableBody');
    const q = state.largeQuery.trim().toLowerCase();
    const cat = state.largeCategory;

    const filtered = state.largeFiles.filter(f => {
      if (cat !== 'all' && f.category !== cat) return false;
      if (q && !f.name.toLowerCase().includes(q) && !f.path.toLowerCase().includes(q)) return false;
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:28px;color:var(--ink-secondary)">No large files match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(f => {
      const isSel = state.selected.has(f.path);
      const showSparse = f.logicalBytes > f.allocBytes * 1.35 && f.logicalBytes - f.allocBytes > 50 * 1024 * 1024;
      return `
        <tr class="${isSel ? 'row-selected' : ''}">
          <td class="col-check">
            ${f.removable
              ? `<input type="checkbox" class="item-checkbox" data-path="${esc(f.path)}" data-name="${esc(f.name)}" data-bytes="${f.allocBytes}" ${isSel ? 'checked' : ''} />`
              : `<span class="lock-icon" title="Protected system file">🔒</span>`
            }
          </td>
          <td>
            <div class="item-main">
              <span class="item-name">${esc(f.name)}</span>
              <span class="item-path">${esc(f.path)}</span>
            </div>
          </td>
          <td class="col-cat"><span class="safety-pill safety-protected">${esc(f.category)}</span></td>
          <td class="col-size mono-num">
            ${fmtBytes(f.allocBytes)}
            ${showSparse ? `<span class="sparse-hint">(${fmtBytes(f.logicalBytes)} logical)</span>` : ''}
          </td>
          <td class="col-age">${fmtAge(f.modTime)}</td>
          <td class="col-actions">
            <button type="button" class="row-btn" data-reveal="${esc(f.path)}">Finder</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  // ==================== CLEANUP & MODAL FLOWS ====================
  function openConfirmModal({ title, desc, items, note, confirmLabel, danger, onConfirm }) {
    const modal = document.getElementById('confirmModal');
    document.getElementById('modalTitle').textContent = title;
    document.getElementById('modalDesc').textContent = desc;
    document.getElementById('modalNote').textContent = note || '';

    const listEl = document.getElementById('modalPathList');
    if (items && items.length > 0) {
      listEl.hidden = false;
      listEl.innerHTML = items.map(it => `
        <div class="modal-path-item">
          <span style="word-break:break-all">${esc(it.path)}</span>
          <strong style="flex-shrink:0">${fmtBytes(it.bytes)}</strong>
        </div>
      `).join('');
    } else {
      listEl.hidden = true;
    }

    const confirmBtn = document.getElementById('modalConfirmBtn');
    confirmBtn.textContent = confirmLabel;
    confirmBtn.classList.toggle('danger', !!danger);
    state.modalAction = onConfirm;
    modal.hidden = false;
  }

  function closeConfirmModal() {
    document.getElementById('confirmModal').hidden = true;
    state.modalAction = null;
  }

  async function executeBatchClean(permanent) {
    const items = Array.from(state.selected.values());
    if (items.length === 0) return;

    openConfirmModal({
      title: permanent ? 'Permanently Delete Selected Files?' : 'Move Selected Items to macOS Trash?',
      desc: permanent
        ? `This will immediately and permanently erase ${items.length} item(s) from your disk. They cannot be recovered from Trash.`
        : `This will safely move ${items.length} item(s) into ~/.Trash.`,
      items,
      note: permanent
        ? 'Protected macOS system files and keychains remain blocked by CoreSlice safety guardrails.'
        : 'Tip: Moving items to Trash keeps them recoverable in Finder until you click "Empty Trash" to release physical APFS blocks.',
      confirmLabel: permanent ? 'Delete Permanently' : 'Move to Trash',
      danger: permanent,
      onConfirm: async () => {
        closeConfirmModal();
        try {
          const paths = items.map(i => i.path);
          const res = await apiPost('/api/clean', { paths, permanent });
          const out = res.outcome;
          // Remove succeeded items from selection
          (out.succeeded || []).forEach(s => state.selected.delete(s.path));
          updateSelectionDock();

          if (out.succeeded && out.succeeded.length > 0) {
            const actionVerb = permanent ? 'Freed' : 'Moved to Trash';
            showToast(`${actionVerb}: ${fmtBytes(out.totalBytes)} (${out.succeeded.length} item${out.succeeded.length === 1 ? '' : 's'})`);
          }
          if (out.failed && out.failed.length > 0) {
            showToast(`${out.failed.length} item(s) skipped: ${out.failed[0].error}`, true);
          }
          await loadFullOverview(true);
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });
  }

  function promptEmptyTrash() {
    const trashSize = state.container ? state.container.trashBytes : 0;
    openConfirmModal({
      title: 'Empty macOS Trash?',
      desc: `Permanently remove all items currently inside ~/.Trash to immediately reclaim ${fmtBytes(trashSize)} of free SSD space.`,
      items: [],
      note: 'This cannot be undone.',
      confirmLabel: `Empty Trash (${fmtBytes(trashSize)})`,
      danger: true,
      onConfirm: async () => {
        closeConfirmModal();
        try {
          const res = await apiPost('/api/trash/empty');
          const out = res.outcome;
          showToast(`Emptied Trash — reclaimed ${fmtBytes(out.totalBytes)}!`);
          await loadFullOverview(true);
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });
  }

  async function revealPath(path) {
    try {
      await apiPost('/api/reveal', { path });
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.mode-tab').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === tabId);
    });
    document.querySelectorAll('.view-panel').forEach(panel => {
      panel.classList.toggle('active', panel.id === `view-${tabId}`);
    });
    if (tabId === 'explorer' && state.explorerData) {
      renderTreemapStage(state.explorerData);
    }
  }

  // ==================== EVENT LISTENERS ====================
  function wireEvents() {
    // Tab switching
    document.querySelectorAll('.mode-tab').forEach(btn => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });

    // Rescan
    document.getElementById('rescanBtn').addEventListener('click', async () => {
      try {
        await apiPost('/api/scan/start');
        pollStatus();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Empty Trash
    document.getElementById('emptyTrashBtn').addEventListener('click', promptEmptyTrash);

    // Open Apple Storage Settings
    document.getElementById('openAppleStorageBtn').addEventListener('click', () => {
      apiPost('/api/open-storage-settings').catch(e => showToast(e.message, true));
    });

    // Select Safe Caches
    document.getElementById('selectAllSafeBtn').addEventListener('click', () => {
      if (!state.analysis || !state.analysis.groups) return;
      let count = 0;
      state.analysis.groups.forEach(g => {
        if (g.safety === 'safe') {
          g.items.forEach(it => {
            if (it.removable) {
              toggleSelect(it.path, it.name, it.allocBytes, true);
              count++;
            }
          });
        }
      });
      syncVisibleCheckboxes();
      renderSmartCleanup();
      showToast(`Selected ${count} safe cache items`);
    });

    // Search inputs
    document.getElementById('smartSearchInput').addEventListener('input', e => {
      state.smartQuery = e.target.value;
      renderSmartCleanup();
    });

    document.getElementById('largeSearchInput').addEventListener('input', e => {
      state.largeQuery = e.target.value;
      renderLargeFiles();
    });

    // Large file category pills
    document.getElementById('largeCategoryPills').addEventListener('click', e => {
      const btn = e.target.closest('.pill[data-cat]');
      if (!btn) return;
      state.largeCategory = btn.getAttribute('data-cat');
      document.querySelectorAll('#largeCategoryPills .pill').forEach(p => p.classList.toggle('active', p === btn));
      renderLargeFiles();
    });

    // Explorer quick jump chips
    document.querySelectorAll('.jump-chip[data-jump]').forEach(chip => {
      chip.addEventListener('click', () => loadExplorerDir(chip.getAttribute('data-jump')));
    });

    // Delegated clicks for checkboxes, Finder reveal, Drill down, Explore
    document.body.addEventListener('change', e => {
      const cb = e.target.closest('input.item-checkbox[data-path]');
      if (!cb) return;
      toggleSelect(
        cb.getAttribute('data-path'),
        cb.getAttribute('data-name'),
        Number(cb.getAttribute('data-bytes') || 0),
        cb.checked
      );
      const row = cb.closest('tr');
      if (row) row.classList.toggle('row-selected', cb.checked);
    });

    document.body.addEventListener('click', e => {
      const revealBtn = e.target.closest('[data-reveal]');
      if (revealBtn) {
        revealPath(revealBtn.getAttribute('data-reveal'));
        return;
      }
      const drillBtn = e.target.closest('[data-drill]');
      if (drillBtn) {
        loadExplorerDir(drillBtn.getAttribute('data-drill'));
        return;
      }
      const exploreBtn = e.target.closest('[data-explore]');
      if (exploreBtn) {
        const p = exploreBtn.getAttribute('data-explore');
        switchTab('explorer');
        loadExplorerDir(p);
        return;
      }
      const appleStorageBtn = e.target.closest('[data-open-apple-storage]');
      if (appleStorageBtn) {
        apiPost('/api/open-storage-settings').catch(err => showToast(err.message, true));
      }
    });

    // Selection dock buttons
    document.getElementById('clearSelectionBtn').addEventListener('click', () => {
      state.selected.clear();
      updateSelectionDock();
      syncVisibleCheckboxes();
    });
    document.getElementById('moveToTrashBtn').addEventListener('click', () => executeBatchClean(false));
    document.getElementById('deletePermanentBtn').addEventListener('click', () => executeBatchClean(true));

    // Modal controls
    document.getElementById('modalCancelBtn').addEventListener('click', closeConfirmModal);
    document.getElementById('modalConfirmBtn').addEventListener('click', () => {
      if (typeof state.modalAction === 'function') state.modalAction();
    });
    document.getElementById('confirmModal').addEventListener('click', e => {
      if (e.target.id === 'confirmModal') closeConfirmModal();
    });

    // Resize treemap cleanly
    let resizeDebounce = null;
    window.addEventListener('resize', () => {
      if (state.activeTab !== 'explorer' || !state.explorerData) return;
      clearTimeout(resizeDebounce);
      resizeDebounce = setTimeout(() => renderTreemapStage(state.explorerData), 120);
    });
  }

  // ==================== INIT ====================
  wireEvents();
  loadFullOverview().finally(() => pollStatus());
})();

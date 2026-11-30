const API = { health: '/api/health', analytics: '/api/analytics', predict: '/api/predict', history: '/api/transactions' };
const featureNames = ['Time', 'Amount', ...Array.from({ length: 28 }, (_, i) => `V${i + 1}`)];
const state = { page: 0, pageSize: 10, total: 0, history: [], analytics: null, activityPeriod: 'day', activityChart: null, mixChart: null, preChart: null, outcomeChart: null, distributionChart: null, spendChart: null, categoryChart: null, toastTimer: null, demoToken: null, demoLoading: false, user: null, csrfToken: '', csrfPromise: null, registerStep: 0, prePage: 0, prePageSize: 10, preTotal: 0, preHistory: [], resetToken: '', currencyRates: null, currencyRateInfo: null, deviceLocationLookupSequence: 0, availability: { email: { timer: null, seq: 0, value: '', status: 'idle' }, username: { timer: null, seq: 0, value: '', status: 'idle' } } };
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
function bindEvent(element, eventName, handler, description = 'optional UI element') {
  if (!element) {
    console.warn(`[Sentinel] ${description} is missing; ${eventName} handler was not attached.`);
    return false;
  }
  element.addEventListener(eventName, handler);
  return true;
}
function bindSelector(selector, eventName, handler) {
  return bindEvent($(selector), eventName, handler, selector);
}

async function api(path, options = {}) {
  const { allowUnauthorized = false, ...fetchOptions } = options;
  const headers = { ...(fetchOptions.body && !(fetchOptions.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}), ...fetchOptions.headers };
  const response = await fetch(path, { ...fetchOptions, headers, credentials: 'same-origin' });
  let payload;
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) {
    if (response.status === 401 && allowUnauthorized) return { unauthorized: true };
    if (response.status === 401 && path.startsWith('/api/v2/') && state.user) {
      state.user = null; state.csrfToken = '';
      $('#logout-confirm')?.classList.add('hidden');
      $('#app-shell')?.classList.add('hidden'); $('#auth-gate')?.classList.remove('hidden');
      showAuthPanel('login'); showToast('Your session expired. Sign in again.', true);
    }
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.payload = payload;
    error.status = response.status;
    throw error;
  }
  return payload;
}

async function loadCsrfToken() {
  if (state.csrfToken) return state.csrfToken;
  if (!state.csrfPromise) {
    state.csrfPromise = api('/api/v2/auth/csrf')
      .then(response => { state.csrfToken = response.csrf_token; return state.csrfToken; })
      .finally(() => { state.csrfPromise = null; });
  }
  return state.csrfPromise;
}

async function authApi(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  if (method === 'GET') return api(path, options);

  // A tab can outlive the server session (for example after a local Flask
  // restart). Refresh and retry once only when the server explicitly reports
  // an expired CSRF token; all other 400 responses keep their normal handling.
  const sendWithToken = async token => api(path, {
    ...options,
    headers: { ...(options.headers || {}), ...(token ? { 'X-CSRF-Token': token } : {}) }
  });
  try {
    return await sendWithToken(await loadCsrfToken());
  } catch (error) {
    if (error.status !== 400 || error.message !== 'Security token expired. Refresh the page and try again.') throw error;
    state.csrfToken = '';
    const freshToken = await loadCsrfToken();
    return sendWithToken(freshToken);
  }
}

function showToast(message, isError = false) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.toggle('error', isError);
  toast.classList.add('show');
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => toast.classList.remove('show'), 3500);
}

function formatNumber(value) { return new Intl.NumberFormat().format(value ?? 0); }
function displayCurrency() { return state.user?.currency_code || 'INR'; }
function formatMoneyValue(value, currency = displayCurrency()) {
  return new Intl.NumberFormat(undefined, { style: 'currency', currency, maximumFractionDigits: 2 }).format(value ?? 0);
}
function convertMoney(value, sourceCurrency, targetCurrency = displayCurrency()) {
  if (sourceCurrency === targetCurrency) return { value: Number(value), rate: 1 };
  const rates = state.currencyRates;
  if (!rates || !Number.isFinite(Number(value)) || !rates[sourceCurrency] || !rates[targetCurrency]) return null;
  const rate = rates[targetCurrency] / rates[sourceCurrency];
  return Number.isFinite(rate) && rate > 0 ? { value: Number(value) * rate, rate } : null;
}
function formatMoney(value, sourceCurrency = displayCurrency()) {
  const converted = convertMoney(value, sourceCurrency);
  return converted ? formatMoneyValue(converted.value) : `${formatMoneyValue(value, sourceCurrency)} (original; rate unavailable)`;
}
function formatTransactionMoneyMarkup(value, sourceCurrency = 'USD') {
  const converted = convertMoney(value, sourceCurrency);
  const display = converted ? formatMoneyValue(converted.value) : `${formatMoneyValue(value, sourceCurrency)} (conversion unavailable)`;
  const rateText = converted && sourceCurrency !== displayCurrency()
    ? ` · 1 ${sourceCurrency} = ${Number(converted.rate).toPrecision(6)} ${displayCurrency()}` : '';
  return `<span class="amount-display">${escapeHtml(display)}</span><small class="amount-original">Original: ${escapeHtml(formatMoneyValue(value, sourceCurrency))} ${sourceCurrency}${escapeHtml(rateText)}</small>`;
}
function convertedAggregate(groups, average = false) {
  if (!Array.isArray(groups)) return null;
  let amount = 0, count = 0;
  for (const group of groups) {
    const converted = convertMoney(group.amount, group.currency);
    if (!converted) return null;
    amount += converted.value; count += Number(group.count || 0);
  }
  return average ? (count ? amount / count : 0) : amount;
}
function formatAggregateMoney(groups, average = false) {
  const converted = convertedAggregate(groups, average);
  return converted == null ? 'Conversion unavailable' : formatMoneyValue(converted);
}
function convertedCurrencyMap(map) {
  if (!map || typeof map !== 'object') return null;
  let total = 0;
  for (const [currency, amount] of Object.entries(map)) {
    const converted = convertMoney(amount, currency);
    if (!converted) return null;
    total += converted.value;
  }
  return total;
}
function formatCurrencyMap(map) {
  const converted = convertedCurrencyMap(map);
  return converted == null ? 'Conversion unavailable' : formatMoneyValue(converted);
}
function updateCurrencySymbol() {
  const code = displayCurrency();
  const parts = new Intl.NumberFormat(undefined, { style: 'currency', currency: code, currencyDisplay: 'narrowSymbol' }).formatToParts(0);
  const symbol = parts.find(part => part.type === 'currency')?.value || code;
  const node = $('#assessment-currency-symbol'); if (node) node.textContent = symbol;
}
async function loadCurrencyRates() {
  try {
    const result = await authApi('/api/v2/currency/rates');
    state.currencyRates = result.rates;
    state.currencyRateInfo = result;
  } catch {
    state.currencyRates = null;
    state.currencyRateInfo = { unavailable: true };
  }
  const target = displayCurrency();
  const targetRate = state.currencyRates?.[target];
  const message = state.currencyRateInfo?.unavailable
    ? 'Exchange rates unavailable. Amounts remain labeled in their original currencies.'
    : `1 USD = ${targetRate} ${target} · ${state.currencyRateInfo.stale ? 'Cached indicative rates' : 'Indicative rates'} updated ${state.currencyRateInfo.last_updated_utc}. `;
  for (const selector of ['#currency-rate-status', '#settings-currency-status']) {
    const node = $(selector); if (!node) continue;
    node.replaceChildren(document.createTextNode(message));
    if (!state.currencyRateInfo?.unavailable) {
      const link = document.createElement('a'); link.href = 'https://www.exchangerate-api.com'; link.target = '_blank'; link.rel = 'noopener noreferrer'; link.textContent = 'Rates by ExchangeRate-API'; node.append(link);
    }
  }
}
function formatDate(value, compact = false) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, compact ? { month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' }).format(date);
}
function statusMarkup(prediction) {
  const fraud = prediction === 'Fraud';
  return `<span class="status-badge ${fraud ? 'badge-fraud' : 'badge-legitimate'}">${fraud ? 'Fraud' : 'Legitimate'}</span>`;
}
function transactionCell(item) {
  return `<span class="tx-id">TX-${String(item.transaction_id).padStart(5, '0')}</span><span class="tx-sub">Model decision</span>`;
}
function tableRow(item, history = false) {
  const amount = item.transaction?.Amount;
  const score = item.fraud_probability_percent ?? (item.fraud_probability * 100);
  const columns = `<td>${transactionCell(item)}</td><td>${formatDate(item.timestamp, !history)}</td><td>${formatTransactionMoneyMarkup(amount, 'USD')}</td><td>${statusMarkup(item.prediction)}</td><td><span class="score-value">${Number(score || 0).toFixed(2)}%</span></td>`;
  return `<tr>${columns}${history ? '<td><span class="row-chevron">↗</span></td>' : ''}</tr>`;
}
function setEmptyRow(selector, colspan, message) {
  $(selector).innerHTML = `<tr><td colspan="${colspan}" class="table-placeholder">${message}</td></tr>`;
}

async function loadHealth() {
  const indicator = $('.live-indicator');
  try { await api(API.health); indicator.innerHTML = '<i></i> API connected'; }
  catch { indicator.innerHTML = '<i class="offline-dot"></i> API unavailable'; indicator.classList.add('offline'); }
}

function chartDefaults() {
  if (!window.Chart) return false;
  Chart.defaults.color = '#788680';
  Chart.defaults.font.family = "'DM Sans', sans-serif";
  Chart.defaults.font.size = 10;
  return true;
}

function activitySeries(analytics) {
  const rows = analytics.daily_analyses || [];
  if (state.activityPeriod === 'day') return rows.slice(-14);
  const grouped = new Map();
  for (const row of rows) {
    const date = new Date(`${row.date}T00:00:00Z`);
    if (Number.isNaN(date.getTime())) continue;
    let key, label;
    if (state.activityPeriod === 'week') {
      const day = (date.getUTCDay() + 6) % 7;
      const start = new Date(date); start.setUTCDate(date.getUTCDate() - day);
      key = start.toISOString().slice(0, 10); label = `Week of ${formatDate(key, true)}`;
    } else {
      key = row.date.slice(0, 7); label = new Intl.DateTimeFormat(undefined, { month: 'short', year: '2-digit', timeZone: 'UTC' }).format(date);
    }
    if (!grouped.has(key)) grouped.set(key, { date: label, low_risk: 0, medium_risk: 0, high_risk: 0 });
    const bucket = grouped.get(key);
    bucket.low_risk += Number(row.low_risk || 0);
    bucket.medium_risk += Number(row.medium_risk || 0);
    bucket.high_risk += Number(row.high_risk || 0);
  }
  return [...grouped.values()].slice(-thisActivityLimit());
}
function thisActivityLimit() { return state.activityPeriod === 'week' ? 12 : 12; }

function renderCharts(analytics) {
  const days = activitySeries(analytics);
  const total = analytics.total_analyses || 0;
  const activityCanvas = $('#activity-chart');
  const activityEmpty = $('#activity-empty');
  if (state.activityChart) state.activityChart.destroy();
  if (total === 0 || days.length === 0) {
    activityCanvas.classList.add('hidden'); activityEmpty.classList.remove('hidden');
  } else if (chartDefaults()) {
    activityCanvas.classList.remove('hidden'); activityEmpty.classList.add('hidden');
    state.activityChart = new Chart(activityCanvas, {
      type: 'line',
      data: { labels: days.map(row => formatDate(row.date, true)), datasets: [
        { label: 'Low risk', data: days.map(row => row.low_risk), borderColor: '#b7ef72', backgroundColor: '#b7ef7215', fill: true, tension: .38, pointRadius: 3, pointHoverRadius: 5, borderWidth: 2 },
        { label: 'Medium risk', data: days.map(row => row.medium_risk), borderColor: '#e9c56f', backgroundColor: '#e9c56f10', fill: false, tension: .38, pointRadius: 3, pointHoverRadius: 5, borderWidth: 2 },
        { label: 'High risk', data: days.map(row => row.high_risk), borderColor: '#ff7779', backgroundColor: '#ff777910', fill: false, tension: .38, pointRadius: 3, pointHoverRadius: 5, borderWidth: 2 }
      ] },
      options: { responsive: true, maintainAspectRatio: false, interaction: { intersect: false, mode: 'index' }, plugins: { legend: { display: false }, tooltip: { backgroundColor: '#202a2a', borderColor: '#34413d', borderWidth: 1, padding: 10, displayColors: true } }, scales: { x: { grid: { display: false }, border: { display: false }, ticks: { maxRotation: 0, autoSkip: true } }, y: { beginAtZero: true, grid: { color: '#ffffff0a' }, border: { display: false }, ticks: { precision: 0, maxTicksLimit: 5 } } } }
    });
  } else { activityCanvas.classList.add('hidden'); activityEmpty.classList.remove('hidden'); activityEmpty.innerHTML = '<strong>Chart library unavailable</strong><span>Check your connection to load Chart.js.</span>'; }

  const mixCanvas = $('#mix-chart');
  const mixEmpty = $('#mix-empty');
  if (state.mixChart) state.mixChart.destroy();
  if (total === 0) { mixCanvas.classList.add('hidden'); mixEmpty.classList.remove('hidden'); }
  else if (chartDefaults()) {
    mixCanvas.classList.remove('hidden'); mixEmpty.classList.add('hidden');
    state.mixChart = new Chart(mixCanvas, { type: 'doughnut', data: { labels: ['Low risk', 'Medium risk', 'High risk'], datasets: [{ data: [analytics.low_risk, analytics.medium_risk, analytics.high_risk], backgroundColor: ['#b7ef72', '#e9c56f', '#ff7779'], borderColor: '#121a1c', borderWidth: 4, hoverOffset: 7 }] }, options: { responsive: true, maintainAspectRatio: false, cutout: '77%', plugins: { legend: { display: false }, tooltip: { backgroundColor: '#202a2a', borderColor: '#34413d', borderWidth: 1, padding: 10, callbacks: { label: context => ` ${context.label}: ${formatNumber(context.raw)}` } } } } });
  } else { mixCanvas.classList.add('hidden'); mixEmpty.classList.remove('hidden'); }
}

function renderDashboardInsights(analytics) {
  const categories = $('#dashboard-categories');
  if (categories) {
    if (!analytics.category_breakdown?.length) categories.innerHTML = '<div class="inline-empty">Category insights appear after your first assessment.</div>';
    else categories.innerHTML = analytics.category_breakdown.slice(0, 4).map((item, index) => `
      <div class="insight-row"><span class="insight-rank">0${index + 1}</span><span class="insight-name">${escapeHtml(item.category)}</span><span class="insight-meta">${formatNumber(item.count)} · ${escapeHtml(formatCurrencyMap(item.amounts_by_currency))}</span></div>`).join('');
  }
  renderDashboardLocation(analytics.location_summary);
}

function renderDashboardLocation(summary) {
  const panel = $('#dashboard-location');
  if (!panel) return;
  const location = summary?.recent_detected_location;
  const permission = summary?.gps_permission_status || 'not_requested';
  const labels = { granted: 'Granted', manual: 'Historical manual entry', denied: 'Denied', unsupported: 'Unavailable', unavailable: 'Unavailable', timeout: 'Request timed out', not_requested: 'Not requested', missing: 'No coordinates', baseline_unavailable: 'No prior baseline', comparison_unavailable: 'Comparison unavailable' };
  const locationText = location ? 'Device location captured' : 'No device location saved';
  const lastAssessment = summary?.last_location_assessment ? formatDate(summary.last_location_assessment, true) : 'No location assessment';
  panel.innerHTML = `<div class="location-mini-row"><span>Recent detected location</span><strong title="Consent-based device coordinates">${escapeHtml(locationText)}</strong></div><div class="location-mini-row"><span>Location anomalies</span><strong>${formatNumber(summary?.location_anomaly_count || 0)}</strong></div><div class="location-mini-row"><span>GPS permission</span><strong>${escapeHtml(labels[permission] || permission.replace(/_/g, ' '))}</strong></div><div class="location-mini-row"><span>Last location assessment</span><strong>${escapeHtml(lastAssessment)}</strong></div>`;
}

function renderDashboardGuardian(alerts) {
  const panel = $('#dashboard-security');
  if (!panel) return;
  if (!alerts?.length) {
    panel.innerHTML = '<div class="inline-empty">No Sentinel Guardian alerts have been recorded for this account.</div>';
    return;
  }
  panel.innerHTML = alerts.slice(0, 3).map(alert => {
    const high = alert.severity === 'high';
    return `<div class="security-mini-row"><span class="alert-indicator ${high ? 'alert-critical' : 'alert-watch'}"></span><span><strong>${escapeHtml(alert.title)}</strong><small>${escapeHtml(alert.severity)} · ${formatDate(alert.created_at, true)}${alert.read_at ? ' · Read' : ' · Unread'}</small></span></div>`;
  }).join('');
}

function renderExtendedAnalytics(analytics = state.analytics) {
  if (!analytics) return;
  if (!chartDefaults()) {
    for (const [canvasId, emptyId] of [['prediction-outcome-chart', 'prediction-outcome-empty'], ['risk-distribution-chart', 'risk-distribution-empty'], ['spend-trend-chart', 'spend-trend-empty'], ['category-chart', 'category-chart-empty']]) {
      const canvas = $('#' + canvasId); const empty = $('#' + emptyId);
      canvas?.classList.add('hidden'); empty?.classList.remove('hidden');
      if (empty) empty.innerHTML = '<strong>Chart library unavailable</strong><span>Check your connection to load the visualization.</span>';
    }
    renderBreakdownList($('#spending-category-list'), analytics.category_breakdown, 'category');
    renderBreakdownList($('#spending-merchant-list'), analytics.merchant_breakdown, 'merchant');
    return;
  }
  const outcomesCanvas = $('#prediction-outcome-chart');
  const outcomesEmpty = $('#prediction-outcome-empty');
  if (outcomesCanvas && outcomesEmpty) {
    if (state.outcomeChart) { state.outcomeChart.destroy(); state.outcomeChart = null; }
    if (!analytics.total_analyses) { outcomesCanvas.classList.add('hidden'); outcomesEmpty.classList.remove('hidden'); }
    else {
      outcomesCanvas.classList.remove('hidden'); outcomesEmpty.classList.add('hidden');
      state.outcomeChart = new Chart(outcomesCanvas, { type: 'doughnut', data: {
        labels: ['Model flagged fraud', 'Model classified legitimate'],
        datasets: [{ data: [analytics.fraud_predictions, analytics.legitimate_predictions], backgroundColor: ['#ff6d78', '#44d7a3'], borderColor: '#11191d', borderWidth: 5, hoverOffset: 8 }]
      }, options: { responsive: true, maintainAspectRatio: false, cutout: '70%', plugins: { legend: { position: 'bottom', labels: { color: '#9aabb4', usePointStyle: true, pointStyle: 'circle', padding: 18, font: { size: 10 } } }, tooltip: { backgroundColor: '#10191e', borderColor: '#26383f', borderWidth: 1 } } } });
    }
  }
  const distributionCanvas = $('#risk-distribution-chart');
  const distributionEmpty = $('#risk-distribution-empty');
  if (distributionCanvas && distributionEmpty) {
    if (state.distributionChart) { state.distributionChart.destroy(); state.distributionChart = null; }
    if (!analytics.total_analyses) { distributionCanvas.classList.add('hidden'); distributionEmpty.classList.remove('hidden'); }
    else {
      distributionCanvas.classList.remove('hidden'); distributionEmpty.classList.add('hidden');
      state.distributionChart = new Chart(distributionCanvas, { type: 'bar', data: {
        labels: ['Low risk', 'Medium risk', 'High risk'],
        datasets: [{ label: 'Assessments', data: [analytics.low_risk, analytics.medium_risk, analytics.high_risk], backgroundColor: ['#44d7a3', '#eebf5b', '#ff6d78'], borderRadius: 6, maxBarThickness: 52 }]
      }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { backgroundColor: '#10191e', borderColor: '#26383f', borderWidth: 1 } }, scales: { x: { grid: { display: false }, border: { display: false }, ticks: { color: '#9aabb4' } }, y: { beginAtZero: true, grid: { color: '#ffffff0a' }, border: { display: false }, ticks: { color: '#83939c', precision: 0 } } } } });
    }
  }
  const spendCanvas = $('#spend-trend-chart');
  const spendEmpty = $('#spend-trend-empty');
  if (spendCanvas && spendEmpty) {
    if (state.spendChart) { state.spendChart.destroy(); state.spendChart = null; }
    if (!analytics.total_analyses) { spendCanvas.classList.add('hidden'); spendEmpty.classList.remove('hidden'); }
    else {
      spendCanvas.classList.remove('hidden'); spendEmpty.classList.add('hidden');
      state.spendChart = new Chart(spendCanvas, { type: 'line', data: {
        labels: analytics.daily_analyses.map(row => formatDate(row.date, true)),
        datasets: [{ label: 'Analyzed amount', data: analytics.daily_analyses.map(row => convertedCurrencyMap(row.amounts_by_currency)), borderColor: '#4eafff', backgroundColor: '#4eafff20', fill: true, tension: .35, pointRadius: 3, pointHoverRadius: 6, borderWidth: 2 }]
      }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { backgroundColor: '#10191e', borderColor: '#26383f', borderWidth: 1, callbacks: { label: context => context.raw == null ? ' Conversion unavailable' : ` ${formatMoneyValue(context.raw)}` } } }, scales: { x: { grid: { display: false }, border: { display: false }, ticks: { color: '#9aabb4', maxRotation: 0 } }, y: { beginAtZero: true, grid: { color: '#ffffff0a' }, border: { display: false }, ticks: { color: '#83939c', callback: value => formatMoneyValue(value) } } } } });
    }
  }
  const categoryCanvas = $('#category-chart');
  const categoryEmpty = $('#category-chart-empty');
  if (categoryCanvas && categoryEmpty) {
    if (state.categoryChart) { state.categoryChart.destroy(); state.categoryChart = null; }
    if (!analytics.category_breakdown?.length) { categoryCanvas.classList.add('hidden'); categoryEmpty.classList.remove('hidden'); }
    else {
      categoryCanvas.classList.remove('hidden'); categoryEmpty.classList.add('hidden');
      state.categoryChart = new Chart(categoryCanvas, { type: 'doughnut', data: {
        labels: analytics.category_breakdown.map(row => row.category),
        datasets: [{ data: analytics.category_breakdown.map(row => convertedCurrencyMap(row.amounts_by_currency)), backgroundColor: ['#44d7a3', '#4eafff', '#b78aff', '#eebf5b', '#ff6d78', '#5ec4cf', '#9aabb4', '#9ad877'], borderColor: '#11191d', borderWidth: 4, hoverOffset: 6 }]
      }, options: { responsive: true, maintainAspectRatio: false, cutout: '62%', plugins: { legend: { position: 'bottom', labels: { color: '#9aabb4', usePointStyle: true, pointStyle: 'circle', padding: 13, font: { size: 9 } } }, tooltip: { backgroundColor: '#10191e', borderColor: '#26383f', borderWidth: 1, callbacks: { label: context => context.raw == null ? ` ${context.label}: conversion unavailable` : ` ${context.label}: ${formatMoneyValue(context.raw)}` } } } } });
    }
  }
  renderBreakdownList($('#spending-category-list'), analytics.category_breakdown, 'category');
  renderBreakdownList($('#spending-merchant-list'), analytics.merchant_breakdown, 'merchant');
  const alerts = $('#security-rows');
  if (alerts) {
    if (!analytics.security_activity?.length) alerts.innerHTML = '<div class="empty-security"><span class="security-empty-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 20 6v5c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10V6l8-3Z"/><path d="m9 12 2 2 4-5"/></svg></span><strong>No elevated signals in your saved history</strong><span>Security indicators will appear if an assessment is high risk or has a high behavioral anomaly score.</span></div>';
    else alerts.innerHTML = analytics.security_activity.map(item => `
      <article class="security-alert-row"><div class="alert-icon ${item.recommendation === 'High Risk' ? 'alert-critical' : 'alert-watch'}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 20 6v5c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10V6l8-3Z"/><path d="M12 8v5m0 3h.01"/></svg></div><div class="alert-main"><div class="alert-title"><strong>${escapeHtml(item.merchant)}</strong><span class="risk-pill ${item.recommendation === 'High Risk' ? 'risk-high' : 'risk-medium'}">${escapeHtml(item.recommendation)}</span></div><p>${escapeHtml(item.suspicious_indicators.join(' · ') || 'Model or behavioral threshold requires review.')}</p><small>${escapeHtml(item.category)} · ${formatDate(item.created_at)} · AS-${item.analysis_id}</small></div><div class="alert-scores"><span>ML <strong>${Number(item.ml_fraud_probability_percent).toFixed(1)}%</strong></span><span>Behavior <strong>${item.behavioral_anomaly_score == null ? '—' : `${Number(item.behavioral_anomaly_score).toFixed(1)}/100`}</strong></span><b>${escapeHtml(formatMoney(item.amount, item.amount_currency))}</b></div></article>`).join('');
  }
}

function renderBreakdownList(container, items, labelKey) {
  if (!container) return;
  if (!items?.length) { container.innerHTML = `<div class="inline-empty">No ${labelKey} activity yet.</div>`; return; }
  const converted = items.map(item => convertedCurrencyMap(item.amounts_by_currency));
  const max = Math.max(...converted.filter(value => value != null), 1);
  container.innerHTML = items.map((item, index) => `<div class="breakdown-row"><div class="breakdown-copy"><strong>${escapeHtml(item[labelKey])}</strong><span>${formatNumber(item.count)} assessment${item.count === 1 ? '' : 's'}</span></div><div class="breakdown-bar"><i style="width:${converted[index] == null ? 0 : Math.min(100, (converted[index] / max) * 100)}%"></i></div><b>${escapeHtml(formatCurrencyMap(item.amounts_by_currency))}</b></div>`).join('');
}

async function loadOverview() {
  try {
    const dashboard = await authApi('/api/v2/dashboard');
    if (dashboard.user) renderAccount(dashboard.user);
    const analytics = dashboard.analytics || { total_analyses: 0, high_risk: 0, medium_risk: 0, low_risk: 0, fraud_predictions: 0, legitimate_predictions: 0, total_amount: 0, average_amount: 0, daily_analyses: [], category_breakdown: [], merchant_breakdown: [], security_activity: [], location_summary: null, average_ml_fraud_probability_percent: 0 };
    state.analytics = analytics;
    $('#stat-total').textContent = formatNumber(analytics.total_analyses);
    $('#stat-fraud').textContent = formatNumber(analytics.fraud_predictions);
    $('#stat-legitimate').textContent = formatNumber(analytics.legitimate_predictions);
    $('#stat-fraud-rate').textContent = `${analytics.total_analyses ? (analytics.fraud_predictions / analytics.total_analyses * 100).toFixed(1) : '0.0'}%`;
    $('#stat-total-amount').textContent = formatAggregateMoney(analytics.amounts_by_currency);
    $('#dashboard-date').textContent = new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric' }).format(new Date());
    $('#mix-total').textContent = formatNumber(analytics.total_analyses);
    $('#mix-legitimate').textContent = formatNumber(analytics.low_risk);
    $('#mix-medium').textContent = formatNumber(analytics.medium_risk);
    $('#mix-fraud').textContent = formatNumber(analytics.high_risk);
    $('#risk-fraud-count').textContent = formatNumber(analytics.fraud_predictions);
    $('#risk-legit-count').textContent = formatNumber(analytics.legitimate_predictions);
    $('#risk-average-probability').textContent = `${Number(analytics.average_ml_fraud_probability_percent).toFixed(2)}%`;
    $('#risk-anomaly-count').textContent = formatNumber(analytics.elevated_anomalies);
    $('#spending-total').textContent = formatAggregateMoney(analytics.amounts_by_currency);
    $('#spending-average').textContent = formatAggregateMoney(analytics.amounts_by_currency, true);
    $('#spending-merchant-count').textContent = formatNumber(analytics.unique_merchant_count || 0);
    const topCategory = analytics.category_breakdown[0];
    $('#spending-top-category').textContent = topCategory ? topCategory.category : '—';
    $('#spending-top-category-count').textContent = topCategory ? `${formatNumber(topCategory.count)} saved assessment${topCategory.count === 1 ? '' : 's'}` : 'No category data yet';
    $('#security-high-count').textContent = formatNumber(analytics.high_risk);
    $('#security-anomaly-count').textContent = formatNumber(analytics.elevated_anomalies);
    $('#security-average-anomaly').textContent = analytics.average_behavioral_anomaly_score == null ? 'Unavailable' : `${Number(analytics.average_behavioral_anomaly_score).toFixed(1)} / 100`;
    $('#report-record-count').textContent = formatNumber(analytics.total_analyses);
    renderCharts(analytics);
    renderDashboardInsights(analytics);
    if ($('#view-risk')?.classList.contains('active') || $('#view-spending')?.classList.contains('active') || $('#view-security')?.classList.contains('active')) renderExtendedAnalytics(analytics);
  } catch (error) { showToast(error.message, true); }
  try {
    const response = await authApi('/api/v2/pretransaction/history?limit=5&offset=0');
    if (!response.transactions.length) setEmptyRow('#recent-rows', 5, 'No saved assessments yet. Analyze a transaction to begin your history.');
    else $('#recent-rows').innerHTML = response.transactions.map(item => assessmentRow(item)).join('');
  } catch (error) { setEmptyRow('#recent-rows', 5, 'Your assessment history is temporarily unavailable.'); showToast(error.message, true); }
  try {
    const response = await authApi('/api/v2/guardian/alerts?limit=5&offset=0');
    renderDashboardGuardian(response.alerts);
  } catch (error) {
    $('#dashboard-security').innerHTML = '<div class="inline-empty">Your security alerts could not be loaded. Try opening Sentinel Guardian again.</div>';
    showToast(error.message, true);
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

function assessmentRow(item) {
  const tone = item.recommendation === 'High Risk' ? 'risk-high' : item.recommendation === 'Medium Risk' ? 'risk-medium' : 'risk-low';
  return `<tr><td><span class="tx-id">AS-${String(item.analysis_id).padStart(5, '0')}</span><span class="tx-sub">${escapeHtml(item.merchant)}</span></td><td>${formatDate(item.transaction_time || item.created_at, true)}</td><td class="amount-cell">${formatTransactionMoneyMarkup(item.amount, item.amount_currency || 'USD')}</td><td><span class="risk-pill ${tone}">${escapeHtml(item.recommendation)}</span></td><td><span class="score-value">${Number(item.ml_fraud_probability_percent).toFixed(2)}%</span></td></tr>`;
}

function createFeatureForm() {
  const grid = $('#feature-grid');
  grid.innerHTML = Array.from({ length: 28 }, (_, index) => {
    const name = `V${index + 1}`;
    return `<label class="field"><span>${name}</span><input type="number" name="${name}" step="any" required inputmode="decimal" placeholder="0.00"></label>`;
  }).join('');
}

async function loadDemoSample(sampleType) {
  const buttons = $$('[data-sample]');
  buttons.forEach(button => { button.disabled = true; });
  state.demoLoading = true;
  state.demoToken = null;
  $('#demo-status').textContent = 'Fetching a real dataset record…';
  try {
    const sample = await api(`/api/demo-samples/${sampleType}`);
    for (const name of featureNames) $('#prediction-form').elements[name].value = sample.features[name];
    state.demoToken = sample.sample_token;
    $('#demo-status').textContent = 'Actual dataset label hidden until prediction.';
    $('#result-content').classList.add('hidden');
    $('#result-placeholder').classList.remove('hidden');
    $('#demo-comparison').classList.add('hidden');
    showToast(`${sampleType === 'fraudulent' ? 'Fraudulent' : 'Legitimate'} dataset sample loaded. Its actual label is hidden until prediction.`);
  } catch (error) {
    $('#demo-status').textContent = 'Could not load a dataset example.';
    showToast(error.message, true);
  } finally {
    state.demoLoading = false;
    buttons.forEach(button => { button.disabled = false; });
  }
}

function displayResult(result) {
  $('#result-placeholder').classList.add('hidden');
  const content = $('#result-content'); content.classList.remove('hidden');
  const isFraud = result.prediction === 'Fraud';
  $('#result-badge').className = `status-badge ${isFraud ? 'badge-fraud' : 'badge-legitimate'}`;
  $('#result-badge').textContent = result.prediction;
  $('#result-title').textContent = isFraud ? 'Potential fraud detected' : 'Transaction appears legitimate';
  $('#result-copy').textContent = isFraud ? 'This transaction was flagged by the fraud detection model.' : 'The model classified this transaction as legitimate.';
  $('#result-percent').textContent = `${Number(result.fraud_probability_percent).toFixed(2)}%`;
  const fill = $('#probability-fill'); fill.style.width = `${Math.min(100, Math.max(0, result.fraud_probability_percent))}%`; fill.classList.toggle('high-risk', isFraud);
  $('#result-id').textContent = `TX-${String(result.transaction_id).padStart(5, '0')}`;
  $('#result-time').textContent = formatDate(result.timestamp);
  if (result.actual_dataset_label) {
    const comparison = $('#demo-comparison');
    comparison.classList.remove('hidden', 'mismatch');
    const matched = Boolean(result.demo_prediction_matches);
    comparison.classList.toggle('mismatch', !matched);
    $('#comparison-icon').textContent = matched ? '✓' : '!';
    $('#actual-label').textContent = result.actual_dataset_label;
    $('#comparison-note').textContent = matched ? 'Model matched the dataset label' : 'Model differs from the dataset label';
  } else {
    $('#demo-comparison').classList.add('hidden');
  }
}

async function submitPrediction(event) {
  event.preventDefault();
  const form = $('#prediction-form');
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  const payload = {};
  for (const name of featureNames) {
    const raw = data.get(name);
    if (raw === '' || !Number.isFinite(Number(raw))) { showToast(`Enter a valid number for ${name}.`, true); form.elements[name].focus(); return; }
    payload[name] = Number(raw);
  }
  const button = $('#submit-prediction');
  button.disabled = true; button.innerHTML = '<span class="button-spinner"></span> Analyzing…';
  try {
    const predictUrl = state.demoToken ? `${API.predict}?demo_sample_token=${encodeURIComponent(state.demoToken)}` : API.predict;
    const result = await api(predictUrl, { method: 'POST', body: JSON.stringify(payload) });
    state.demoToken = null;
    $('#demo-status').textContent = 'Load an actual transaction from the Kaggle dataset.';
    displayResult(result); showToast('Legacy PCA prediction completed and saved to its history.');
  } catch (error) { showToast(error.message, true); }
  finally { button.disabled = false; button.innerHTML = '<span>Analyze transaction</span><b>→</b>'; }
}

async function loadHistory() {
  const offset = state.page * state.pageSize;
  try {
    const result = await api(`${API.history}?limit=${state.pageSize}&offset=${offset}`);
    state.history = result.transactions; state.total = result.total ?? result.count;
    $('#history-summary').textContent = `${formatNumber(state.total)} prediction${state.total === 1 ? '' : 's'} saved in SQLite`;
    renderHistoryRows();
    $('#page-label').textContent = state.total ? `Showing ${offset + 1}–${offset + state.history.length} of ${formatNumber(state.total)}` : 'No transactions yet';
    $('#page-prev').disabled = state.page === 0;
    $('#page-next').disabled = offset + state.pageSize >= state.total;
  } catch (error) { setEmptyRow('#history-rows', 6, 'Could not load transaction history.'); showToast(error.message, true); }
}

function renderHistoryRows() {
  const query = $('#history-search').value.trim().toLowerCase();
  const visible = state.history.filter(item => !query || String(item.transaction_id).includes(query) || item.prediction.toLowerCase().includes(query));
  if (!visible.length) setEmptyRow('#history-rows', 6, query ? 'No transactions match your search.' : 'No predictions recorded yet.');
  else $('#history-rows').innerHTML = visible.map(item => tableRow(item, true)).join('');
}

function localDateTimeValue(date = new Date()) {
  const pad = value => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

async function loadPreHistory() {
  const body = $('#pre-history-rows');
  const accountBody = $('#account-history-rows');
  if (!state.user) {
    if (body) body.innerHTML = '<tr><td colspan="6" class="table-placeholder">Sign in to view your account history.</td></tr>';
    if (accountBody) accountBody.innerHTML = '<tr><td colspan="6" class="table-placeholder">Sign in to view your account history.</td></tr>';
    $('#pre-history-summary').textContent = 'Your analysis history is private to your account.';
    $('#account-history-summary').textContent = 'Your analysis history is private to your account.';
    $('#pre-page-label').textContent = 'Sign in required';
    $('#pre-page-prev').disabled = true; $('#pre-page-next').disabled = true;
    $('#account-page-label').textContent = 'Sign in required';
    $('#account-page-prev').disabled = true; $('#account-page-next').disabled = true;
    $('#pre-stat-total').textContent = '?'; $('#pre-stat-high').textContent = '?';
    $('#pre-stat-ml').textContent = '?'; $('#pre-stat-anomaly').textContent = '?';
    if (state.preChart) { state.preChart.destroy(); state.preChart = null; }
    $('#pre-activity-chart').classList.add('hidden'); $('#pre-activity-empty').classList.remove('hidden');
    return;
  }
  const offset = state.prePage * state.prePageSize;
  try {
    const response = await authApi('/api/v2/pretransaction/history?limit=' + state.prePageSize + '&offset=' + offset);
    await loadPreAnalytics();
    state.preTotal = response.total; state.preHistory = response.transactions;
    const summary = formatNumber(response.total) + ' assessment' + (response.total === 1 ? '' : 's');
    $('#pre-history-summary').textContent = summary + ' for your profile';
    $('#account-history-summary').textContent = summary + ' in your private account history';
    if (body) {
      body.replaceChildren();
      if (!response.transactions.length) body.innerHTML = '<tr><td colspan="6" class="table-placeholder">No assessments recorded yet.</td></tr>';
      else for (const item of response.transactions) {
        const row = document.createElement('tr');
        const cells = [formatDate(item.created_at), item.merchant, '', item.recommendation,
          Number(item.ml_fraud_probability_percent).toFixed(2) + '%',
          item.behavioral_anomaly_score == null ? 'Unavailable' : Number(item.behavioral_anomaly_score).toFixed(1) + ' / 100'];
        for (const [index, value] of cells.entries()) { const cell = document.createElement('td'); if (index === 2) { cell.className = 'amount-cell'; cell.innerHTML = formatTransactionMoneyMarkup(item.amount, item.amount_currency || 'USD'); } else cell.textContent = value; row.append(cell); }
        body.append(row);
      }
    }
    renderAccountHistoryRows();
    const pageText = response.total ? 'Showing ' + (offset + 1) + ' to ' + (offset + response.count) + ' of ' + formatNumber(response.total) : 'No transactions yet';
    $('#pre-page-label').textContent = pageText; $('#account-page-label').textContent = pageText;
    $('#pre-page-prev').disabled = state.prePage === 0; $('#account-page-prev').disabled = state.prePage === 0;
    $('#pre-page-next').disabled = offset + state.prePageSize >= response.total;
    $('#account-page-next').disabled = offset + state.prePageSize >= response.total;
  } catch (error) {
    if (body) body.innerHTML = '<tr><td colspan="6" class="table-placeholder">Could not load this profile history.</td></tr>';
    if (accountBody) accountBody.innerHTML = '<tr><td colspan="6" class="table-placeholder">Could not load your account history. Refresh to retry.</td></tr>';
    showToast(error.message, true);
  }
}

function renderAccountHistoryRows() {
  const body = $('#account-history-rows');
  if (!body) return;
  const query = ($('#account-history-search')?.value || '').trim().toLowerCase();
  const rows = state.preHistory.filter(item => !query || String(item.analysis_id).includes(query) || String(item.merchant).toLowerCase().includes(query) || String(item.category).toLowerCase().includes(query) || String(item.recommendation).toLowerCase().includes(query));
  body.replaceChildren();
  if (!rows.length) {
    const row = document.createElement('tr'); const cell = document.createElement('td');
    cell.colSpan = 6; cell.className = 'table-placeholder';
    cell.textContent = query ? 'No assessments on this page match your filter.' : 'No saved assessments yet. Analyze a transaction to begin.';
    row.append(cell); body.append(row); return;
  }
  for (const item of rows) {
    const row = document.createElement('tr');
    const values = ['AS-' + String(item.analysis_id).padStart(5, '0') + ' ? ' + item.merchant,
      formatDate(item.created_at), '', item.recommendation,
      Number(item.ml_fraud_probability_percent).toFixed(2) + '%',
      item.behavioral_anomaly_score == null ? 'Unavailable' : Number(item.behavioral_anomaly_score).toFixed(1) + ' / 100'];
    values.forEach((value, index) => {
      const cell = document.createElement('td');
      if (index === 3) {
        const badge = document.createElement('span');
        badge.className = 'risk-pill ' + (item.recommendation === 'High Risk' ? 'risk-high' : item.recommendation === 'Medium Risk' ? 'risk-medium' : 'risk-low');
        badge.textContent = value; cell.append(badge);
      } else if (index === 2) { cell.className = 'amount-cell'; cell.innerHTML = formatTransactionMoneyMarkup(item.amount, item.amount_currency || 'USD'); }
      else cell.textContent = value;
      row.append(cell);
    });
    body.append(row);
  }
}

async function loadPreAnalytics() {
  if (!state.user) return;
  try {
    const result = await authApi('/api/v2/pretransaction/analytics');
    $('#pre-stat-total').textContent = formatNumber(result.total_analyses);
    $('#pre-stat-high').textContent = formatNumber(result.high_risk);
    $('#pre-stat-ml').textContent = Number(result.average_ml_fraud_probability_percent).toFixed(2);
    $('#pre-stat-anomaly').textContent = result.average_behavioral_anomaly_score == null ? '—' : Number(result.average_behavioral_anomaly_score).toFixed(1);
    const canvas = $('#pre-activity-chart');
    const empty = $('#pre-activity-empty');
    if (state.preChart) { state.preChart.destroy(); state.preChart = null; }
    if (!result.total_analyses || !result.daily_analyses?.length || !chartDefaults()) {
      canvas.classList.add('hidden'); empty.classList.remove('hidden');
      empty.innerHTML = result.total_analyses ? '<strong>Chart library unavailable</strong><span>Check your connection to load Chart.js.</span>' : '<strong>No assessments for this profile yet</strong><span>Saved analysis activity will appear here.</span>';
      return;
    }
    canvas.classList.remove('hidden'); empty.classList.add('hidden');
    state.preChart = new Chart(canvas, {
      type: 'bar',
      data: { labels: result.daily_analyses.map(row => formatDate(row.date, true)), datasets: [
        { label: 'Low risk', data: result.daily_analyses.map(row => row.low_risk), backgroundColor: '#b7ef72', borderRadius: 3, stack: 'risk' },
        { label: 'Medium risk', data: result.daily_analyses.map(row => row.medium_risk), backgroundColor: '#e9c56f', borderRadius: 3, stack: 'risk' },
        { label: 'High risk', data: result.daily_analyses.map(row => row.high_risk), backgroundColor: '#ff7779', borderRadius: 3, stack: 'risk' }
      ] },
      options: { responsive: true, maintainAspectRatio: false, interaction: { intersect: false, mode: 'index' }, plugins: { legend: { display: false }, tooltip: { backgroundColor: '#202a2a', borderColor: '#34413d', borderWidth: 1, padding: 10 } }, scales: { x: { stacked: true, grid: { display: false }, border: { display: false }, ticks: { maxRotation: 0, autoSkip: true } }, y: { stacked: true, beginAtZero: true, grid: { color: '#ffffff0a' }, border: { display: false }, ticks: { precision: 0, maxTicksLimit: 5 } } } }
    });
  } catch (error) { showToast(error.message, true); }
}

function displayPreResult(result) {
  const recommendation = result.recommendation;
  const pill = $('#risk-recommendation');
  pill.textContent = recommendation;
  pill.className = `risk-pill ${recommendation === 'High Risk' ? 'risk-high' : recommendation === 'Medium Risk' ? 'risk-medium' : 'risk-low'}`;
  const probability = Number(result.ml_fraud_probability_percent);
  $('#ml-probability').textContent = `${probability.toFixed(2)}%`;
  $('#ml-probability-fill').style.width = `${Math.min(100, Math.max(0, probability))}%`;
  $('#ml-probability-fill').classList.toggle('high-risk', result.model_prediction === 'Fraud');
  $('#model-classification').textContent = `Model class: ${result.model_prediction} · validation-selected threshold`;
  const sourceCurrency = result.amount_currency || result.transaction?.amount_currency || displayCurrency();
  const conversionNote = $('#assessment-conversion-note');
  if (conversionNote) {
    const updated = result.model_conversion_rate_updated_at ? ` Rate data updated ${result.model_conversion_rate_updated_at}.` : '';
    conversionNote.textContent = `Original amount: ${formatMoneyValue(result.transaction?.amount, sourceCurrency)}. Model input: ${formatMoneyValue(result.model_amount_usd, 'USD')}; 1 ${sourceCurrency} = ${Number(result.model_conversion_rate_to_usd || 1).toPrecision(6)} USD.${updated}`;
  }
  const anomaly = result.behavioral_anomaly_score;
  $('#behavior-score').textContent = anomaly == null ? 'Unavailable' : `${Number(anomaly).toFixed(1)} / 100`;
  $('#behavior-score-fill').style.width = anomaly == null ? '0%' : `${Math.max(0, Math.min(100, Number(anomaly)))}%`;
  $('#history-status').textContent = result.history_status === 'available' ? 'Based on this profile’s prior transactions' : result.history_status === 'cold_start' ? 'Cold start · no earlier transactions for this profile' : 'Limited history · score withheld until five prior transactions';
  $('#pre-result-caption').textContent = `Assessment TX-${result.analysis_id} · ${formatDate(result.created_at)}`;
  const summary = result.profile_summary;
  const summaryNode = $('#profile-summary');
  summaryNode.replaceChildren();
  const summaryTitle = document.createElement('strong'); summaryTitle.textContent = 'Profile behavior'; summaryNode.append(summaryTitle);
  const summaryText = document.createElement('span');
  summaryText.textContent = summary.prior_transaction_count === 0
    ? 'No earlier history; model uses population-level patterns and the anomaly score is unavailable.'
    : `${formatNumber(summary.prior_transaction_count)} prior transactions · average ${summary.average_spending == null ? '—' : formatMoney(summary.average_spending, summary.average_spending_currency || 'USD')} · ${summary.transactions_per_day ?? '—'} per day`;
  summaryNode.append(summaryText);
  const list = $('#suspicious-indicators'); list.replaceChildren();
  if (!result.suspicious_indicators.length) { const li = document.createElement('li'); li.textContent = 'No behavioral indicators were raised.'; list.append(li); }
  else for (const indicator of result.suspicious_indicators) { const li = document.createElement('li'); li.textContent = indicator; list.append(li); }
  const location = result.location_anomaly_score;
  $('#location-score').textContent = location == null ? 'Unavailable' : `${Number(location).toFixed(1)} / 100`;
  $('#location-score-fill').style.width = location == null ? '0%' : `${Math.max(0, Math.min(100, Number(location)))}%`;
  const locationStatus = result.location_anomaly_status;
  const locationSummary = $('#location-summary');
  if (locationStatus === 'potential_rapid_travel') {
    locationSummary.textContent = `${result.location_distance_km} km across ${result.location_elapsed_minutes} minutes (${result.location_speed_kmh} km/h). Review this signal; it is not a verified transaction location.`;
  } else if (locationStatus === 'compared') {
    locationSummary.textContent = `${result.location_distance_km} km from the prior device point over ${result.location_elapsed_minutes} minutes. No rapid-travel indicator.`;
  } else if (locationStatus === 'baseline_unavailable') locationSummary.textContent = 'A device point was saved, but this profile has no earlier GPS point for comparison.';
  else if (locationStatus === 'denied') locationSummary.textContent = 'Location permission was denied. Assessment continues without GPS.';
  else if (locationStatus === 'unsupported') locationSummary.textContent = 'This browser does not support device geolocation.';
  else locationSummary.textContent = 'No device location comparison is available.';
  const locationList = $('#location-indicators'); locationList.replaceChildren();
  if (!result.location_suspicious_indicators?.length) {
    const li = document.createElement('li'); li.textContent = locationStatus === 'compared' ? 'No suspicious location change was detected.' : 'No location alert was generated.'; locationList.append(li);
  } else for (const indicator of result.location_suspicious_indicators) { const li = document.createElement('li'); li.textContent = indicator; locationList.append(li); }
  const timing = result.timing_anomaly_score;
  $('#timing-score').textContent = timing == null ? 'Unavailable' : `${Number(timing).toFixed(1)} / 100`;
  $('#timing-score-fill').style.width = timing == null ? '0%' : `${Math.max(0, Math.min(100, Number(timing)))}%`;
  $('#timing-summary').textContent = result.timing_explanation || 'No timing comparison is available.';
  const timingList = $('#timing-indicators'); timingList.replaceChildren();
  if (!result.timing_suspicious_indicators?.length) {
    const li = document.createElement('li');
    li.textContent = result.timing_anomaly_status === 'insufficient_history' ? 'More earlier transactions are needed before timing can be assessed.' : 'No unusual transaction timing indicator was raised.';
    timingList.append(li);
  } else for (const indicator of result.timing_suspicious_indicators) { const li = document.createElement('li'); li.textContent = indicator; timingList.append(li); }
}

function setGpsPermission(status, message) {
  const hidden = $('#pretransaction-form')?.elements?.gps_permission_status;
  if (hidden) hidden.value = status;
  const display = $('#gps-permission-status');
  if (display) display.textContent = message;
}

function clearDeviceLocation() {
  const form = $('#pretransaction-form');
  for (const name of ['gps_latitude', 'gps_longitude', 'gps_accuracy_m']) {
    const field = form?.elements?.[name];
    if (field) field.value = '';
  }
  const display = $('#device-location-name');
  if (display) display.textContent = 'No location shared.';
  $('#device-location-attribution')?.classList.add('hidden');
}

async function resolveDeviceLocationName(latitude, longitude, sequence) {
  const display = $('#device-location-name');
  if (display) display.textContent = 'Location captured';
  try {
    const result = await authApi('/api/v2/location/reverse-geocode', {
      method: 'POST', body: JSON.stringify({ latitude, longitude })
    });
    if (sequence !== state.deviceLocationLookupSequence) return;
    if (result.location_name && display) {
      display.textContent = result.location_name;
      $('#device-location-attribution')?.classList.remove('hidden');
    }
  } catch {
    // Optional reverse geocoding can fail independently of the assessment.
    if (sequence === state.deviceLocationLookupSequence && display) display.textContent = 'Location captured';
  }
}

function requestDeviceLocation() {
  const button = $('#request-device-gps');
  const form = $('#pretransaction-form');
  if (!button || !form) return;
  const sequence = ++state.deviceLocationLookupSequence;
  clearDeviceLocation();
  if (!navigator.geolocation) {
    setGpsPermission('unsupported', 'This browser does not support device location. You can continue without sharing it.');
    button.disabled = false; button.textContent = 'Retry Location';
    return;
  }
  button.disabled = true;
  button.textContent = 'Requesting location?';
  setGpsPermission('not_requested', 'Waiting for the browser location prompt?');
  try {
    navigator.geolocation.getCurrentPosition(position => {
      const { latitude, longitude, accuracy } = position.coords;
      form.elements.gps_latitude.value = String(latitude);
      form.elements.gps_longitude.value = String(longitude);
      form.elements.gps_accuracy_m.value = Number.isFinite(accuracy) ? String(accuracy) : '';
      setGpsPermission('granted', 'Location permission granted. This device location is available for the assessment.');
      button.disabled = false; button.textContent = 'Change Location';
      void resolveDeviceLocationName(latitude, longitude, sequence);
    }, error => {
      clearDeviceLocation();
      if (error.code === 1) setGpsPermission('denied', 'Location permission was denied. You can continue without sharing it.');
      else if (error.code === 3) setGpsPermission('timeout', 'The location request timed out. Check your device and retry.');
      else setGpsPermission('unavailable', 'Device location is unavailable. You can continue without sharing it or retry.');
      button.disabled = false; button.textContent = 'Retry Location';
    }, { enableHighAccuracy: false, maximumAge: 0, timeout: 12000 });
  } catch {
    clearDeviceLocation();
    setGpsPermission('unavailable', 'The browser could not access device location. You can continue without sharing it or retry.');
    button.disabled = false; button.textContent = 'Retry Location';
  }
}

async function submitPretransaction(event) {
  event.preventDefault();
  if (!state.user) { showToast('Sign in to assess a transaction.', true); return; }
  const form = $('#pretransaction-form');
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  const amount = Number(data.get('amount'));
  const parsedTime = new Date(data.get('transaction_time'));
  if (!Number.isFinite(amount) || amount < 0 || Number.isNaN(parsedTime.getTime())) { showToast('Check the amount and transaction time.', true); return; }
  const payload = {
    amount, merchant: String(data.get('merchant')).trim(), category: String(data.get('category')).trim(),
    transaction_location: String(data.get('transaction_location') || '').trim(), transaction_time: parsedTime.toISOString(),
    payment_mode: String(data.get('payment_mode') || ''), device_status: String(data.get('device_status') || ''),
    transaction_context: String(data.get('transaction_context') || ''), device_type: String(data.get('device_type') || ''),
    gps_latitude: data.get('gps_latitude') === '' ? null : Number(data.get('gps_latitude')),
    gps_longitude: data.get('gps_longitude') === '' ? null : Number(data.get('gps_longitude')),
    gps_accuracy_m: data.get('gps_accuracy_m') === '' ? null : Number(data.get('gps_accuracy_m')),
    gps_permission_status: String(data.get('gps_permission_status') || 'not_requested')
  };
  const button = $('#submit-pretransaction');
  button.disabled = true; button.innerHTML = '<span class="button-spinner"></span> Assessing…';
  try {
    const result = await authApi('/api/v2/pretransaction/assess', { method: 'POST', body: JSON.stringify(payload) });
    displayPreResult(result); await loadPreHistory(); await loadOverview(); showToast('Risk assessment saved to this profile’s history.');
  } catch (error) { showToast(error.message, true); }
  finally { button.disabled = false; button.innerHTML = '<span>Assess transaction</span><b>→</b>'; }
}

function showAuthPanel(name) {
  for (const panel of ['login', 'register', 'forgot', 'reset']) $(`#auth-${panel}-panel`)?.classList.toggle('hidden', panel !== name);
  if (name === 'register') setRegisterStep(0);
  if (name === 'forgot') void loadRecoveryStatus();
}

function setRegisterStep(step) {
  state.registerStep = Math.max(0, Math.min(2, step));
  $$('.register-step').forEach(item => item.classList.toggle('hidden', Number(item.dataset.step) !== state.registerStep));
  const titles = ['Personal information', 'Account security', 'Spending preferences'];
  const title = $('#register-step-title'); if (title) title.textContent = titles[state.registerStep];
  const count = $('#register-step-count'); if (count) count.textContent = `STEP ${state.registerStep + 1} OF 3`;
  const fill = $('#register-step-fill'); if (fill) fill.style.width = `${((state.registerStep + 1) / 3) * 100}%`;
  $$('.step-dots i').forEach((dot, index) => dot.classList.toggle('active', index <= state.registerStep));
  $('#register-back')?.classList.toggle('hidden', state.registerStep === 0);
  $('#register-next')?.classList.toggle('hidden', state.registerStep === 2);
  $('#register-submit')?.classList.toggle('hidden', state.registerStep !== 2);
}

function registerControl(name) { return $('#register-form')?.elements?.namedItem(name) ?? null; }

function registrationFeedback(name) {
  if (name === 'preferred_categories') return $('#category-error');
  const control = registerControl(name);
  const field = control?.closest('.field, .avatar-upload');
  if (!field) return null;
  let feedback = name === 'avatar' ? $('#avatar-feedback') : $('.field-feedback', field);
  if (!feedback) {
    feedback = document.createElement('small');
    feedback.className = 'field-feedback';
    feedback.setAttribute('aria-live', 'polite');
    if (name === 'avatar') { feedback.id = 'avatar-feedback'; field.after(feedback); }
    else field.append(feedback);
  }
  return feedback;
}

function setRegistrationState(name, status, message = '') {
  const feedback = registrationFeedback(name);
  if (name === 'preferred_categories') {
    const fieldset = $('#register-form fieldset.category-picker');
    fieldset?.classList.toggle('is-invalid', status === 'invalid');
    fieldset?.classList.toggle('is-valid', status === 'valid');
    if (feedback) { feedback.textContent = message; feedback.classList.toggle('hidden', !message); }
    return;
  }
  const control = registerControl(name);
  const field = control?.closest('.field, .avatar-upload');
  field?.classList.toggle('is-invalid', status === 'invalid');
  field?.classList.toggle('is-valid', status === 'valid');
  field?.classList.toggle('is-pending', status === 'pending');
  if (feedback) {
    feedback.textContent = message;
    feedback.dataset.status = status;
    feedback.classList.toggle('hidden', !message);
  }
  if (control) control.setAttribute('aria-invalid', status === 'invalid' ? 'true' : 'false');
}

function localRegistrationError(name) {
  const value = String(registerControl(name)?.value ?? '');
  const trimmed = value.trim();
  if (name === 'full_name' && trimmed.length < 2) return trimmed ? 'Enter at least 2 characters.' : 'Enter your full name.';
  if (name === 'email') {
    if (!trimmed) return 'Enter your email address.';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed)) return 'Enter a valid email address.';
  }
  if (name === 'phone' && trimmed && !/^\+?[0-9 ()-]{7,24}$/.test(trimmed)) return 'Enter a valid phone number or leave this blank.';
  if (name === 'username') {
    if (trimmed.length < 3 || trimmed.length > 24) return 'Username must be 3 to 24 characters.';
    if (!/^[A-Za-z0-9_.-]+$/.test(trimmed)) return 'Use only letters, numbers, dots, underscores, or hyphens.';
  }
  if (name === 'password') {
    const rules = passwordRules(value);
    if (!Object.values(rules).every(Boolean)) return 'Meet all five password requirements.';
  }
  if (name === 'confirm_password') {
    if (!value) return 'Confirm your password.';
    if (value !== (registerControl('password')?.value ?? '')) return 'Passwords do not match.';
  }
  if (name === 'avatar') {
    const file = registerControl('avatar')?.files?.[0];
    if (file && file.size > 2 * 1024 * 1024) return 'Profile pictures must be 2 MB or smaller.';
    if (file && !['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) return 'Choose a JPEG, PNG, or WEBP image.';
  }
  if (name === 'monthly_spending_range' && !registerControl(name)?.value) return 'Choose a monthly spending range.';
  if (name === 'primary_city' && trimmed.length < 2) return trimmed ? 'Enter at least 2 characters.' : 'Enter your primary city.';
  if (name === 'preferred_categories') {
    const count = $$('input[name="preferred_categories"]:checked', $('#register-form')).length;
    if (count < 1 || count > 5) return 'Choose between 1 and 5 categories.';
  }
  return '';
}

async function checkRegistrationAvailability(name) {
  const entry = state.availability[name];
  const control = registerControl(name);
  if (!control) { setRegistrationState(name, 'invalid', 'This field is unavailable. Reload the page and try again.'); return false; }
  const value = String(control.value).trim();
  const localError = localRegistrationError(name);
  if (localError) { entry.status = 'invalid'; entry.value = value; setRegistrationState(name, 'invalid', localError); return false; }
  clearTimeout(entry.timer);
  const sequence = ++entry.seq;
  entry.value = value;
  entry.status = 'pending';
  setRegistrationState(name, 'pending', `Checking ${name}…`);
  try {
    const result = await api(`/api/v2/auth/availability?field=${encodeURIComponent(name)}&value=${encodeURIComponent(value)}`);
    if (sequence !== entry.seq || value !== String(registerControl(name)?.value ?? '').trim()) return false;
    if (!result.valid || !result.available) {
      entry.status = 'invalid';
      setRegistrationState(name, 'invalid', result.error || result.message || `That ${name} is already in use.`);
      return false;
    }
    entry.status = 'available';
    setRegistrationState(name, 'valid', result.message);
    return true;
  } catch (error) {
    if (sequence !== entry.seq) return false;
    entry.status = 'error';
    const message = error.status === 429 ? error.message : error instanceof TypeError ? `Could not check ${name} availability. Check your connection and retry.` : error.message;
    setRegistrationState(name, 'invalid', message);
    return false;
  }
}

function scheduleAvailabilityCheck(name) {
  const entry = state.availability[name];
  const control = registerControl(name);
  if (!entry || !control) return;
  clearTimeout(entry.timer);
  entry.seq++;
  const value = String(control.value).trim();
  entry.value = value;
  entry.status = 'idle';
  if (localRegistrationError(name)) return;
  entry.status = 'pending';
  setRegistrationState(name, 'pending', `Checking ${name}…`);
  const sequence = entry.seq;
  entry.timer = setTimeout(() => {
    if (entry.seq === sequence) checkRegistrationAvailability(name);
  }, 450);
}

function focusRegistrationField(name) {
  const step = name === 'preferred_categories' || name === 'avatar' ? 2 : Number(registerControl(name)?.closest('.register-step')?.dataset.step ?? 0);
  setRegisterStep(step);
  const control = name === 'preferred_categories' ? $('input[name="preferred_categories"]', $('#register-form')) : registerControl(name);
  requestAnimationFrame(() => {
    control?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    control?.focus({ preventScroll: true });
  });
}

async function validateRegistrationField(name, force = false) {
  const control = registerControl(name);
  const value = String(control?.value ?? '');
  if (!control && name !== 'preferred_categories') {
    setRegistrationState(name, 'invalid', 'This field is unavailable. Reload the page and try again.');
    return false;
  }
  if (!force && !value.trim() && name !== 'preferred_categories') {
    setRegistrationState(name, 'idle', '');
    return true;
  }
  const error = localRegistrationError(name);
  if (error) {
    setRegistrationState(name, 'invalid', error);
    return false;
  }
  if (name === 'email' || name === 'username') {
    const entry = state.availability[name];
    if (entry.value === value.trim() && entry.status === 'available') return true;
    return checkRegistrationAvailability(name);
  }
  setRegistrationState(name, 'valid', name === 'confirm_password' ? 'Passwords match.' : '');
  return true;
}

const registrationSteps = [
  ['full_name', 'email', 'phone'],
  ['username', 'password', 'confirm_password'],
  ['monthly_spending_range', 'preferred_categories', 'primary_city', 'avatar']
];

async function validateRegisterStep(step, focus = true) {
  const generalError = $('#register-error'); if (generalError) generalError.textContent = '';
  for (const name of registrationSteps[step]) {
    const valid = await validateRegistrationField(name, true);
    if (!valid) {
      if (focus) focusRegistrationField(name);
      return false;
    }
  }
  return true;
}

function passwordRules(password) {
  return {
    length: password.length >= 12,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[^A-Za-z0-9]/.test(password)
  };
}

function updatePasswordStrength() {
  const passwordInput = registerControl('password');
  if (!passwordInput) return;
  const password = passwordInput.value;
  const rules = passwordRules(password);
  const passed = Object.values(rules).filter(Boolean).length;
  const strength = passed === 5 ? 'strong' : passed >= 3 ? 'medium' : 'weak';
  const meter = $('#password-strength');
  if (meter) meter.dataset.strength = strength;
  if (meter) $$('.strength-bars i', meter).forEach((bar, index) => bar.classList.toggle('filled', index < (strength === 'strong' ? 3 : strength === 'medium' ? 2 : passed ? 1 : 0)));
  const strengthLabel = $('#password-strength-label'); if (strengthLabel) strengthLabel.textContent = strength[0].toUpperCase() + strength.slice(1);
  for (const [name, passedRule] of Object.entries(rules)) {
    const item = $(`[data-password-rule="${name}"]`);
    item?.classList.toggle('met', passedRule);
    item?.setAttribute('aria-checked', String(passedRule));
  }
  validateRegistrationField('password', Boolean(password));
  validateRegistrationField('confirm_password', Boolean(registerControl('confirm_password')?.value));
}

function setAvatarPreview(container, source) {
  container.replaceChildren();
  if (!source) { container.textContent = '+'; return; }
  const image = document.createElement('img'); image.src = source; image.alt = 'Profile picture preview'; container.append(image);
}

function renderAccount(user) {
  if (!user) return;
  state.user = user;
  updateCurrencySymbol();
  const firstName = (user.full_name || 'there').trim().split(/\s+/)[0];
  const textValues = {
    '#welcome-name': firstName, '#account-full-name': user.full_name, '#account-email': user.email,
    '#sidebar-user-name': user.full_name, '#sidebar-user-handle': `@${user.username}`
  };
  for (const [selector, value] of Object.entries(textValues)) { const node = $(selector); if (node) node.textContent = value; }
  const initials = (user.full_name.match(/\b\p{L}/gu) || []).slice(0, 2).join('').toUpperCase() || 'S';
  for (const node of [$('#top-avatar'), $('#sidebar-avatar'), $('#account-avatar')].filter(Boolean)) {
    node.replaceChildren();
    if (user.avatar_url) {
      const image = document.createElement('img'); image.src = `${user.avatar_url}?v=${encodeURIComponent(user.updated_at || user.created_at || '')}`; image.alt = `${user.full_name} profile picture`; node.append(image);
    } else node.textContent = initials;
  }
}

function showSignedIn(user, csrfToken) {
  state.csrfToken = csrfToken || state.csrfToken;
  renderAccount(user);
  $('#auth-gate')?.classList.add('hidden');
  $('#app-shell')?.classList.remove('hidden');
  loadHealth();
  void loadCurrencyRates().finally(() => { loadOverview(); void loadPreHistory(); });
}

async function initializeAuth() {
  try {
    await loadCsrfToken();
    const resetToken = new URLSearchParams(location.hash.replace(/^#/, '')).get('reset_token');
    if (resetToken) {
      state.resetToken = resetToken;
      const tokenInput = $('#reset-token'); if (tokenInput) tokenInput.value = resetToken;
      showAuthPanel('reset'); return;
    }
    const response = await api('/api/v2/auth/me', { allowUnauthorized: true });
    if (response.unauthorized) {
      $('#app-shell')?.classList.add('hidden'); $('#auth-gate')?.classList.remove('hidden'); showAuthPanel('login'); return;
    }
    await showSignedIn(response.user, response.csrf_token);
  } catch {
    $('#app-shell')?.classList.add('hidden'); $('#auth-gate')?.classList.remove('hidden'); showAuthPanel('login');
  }
}

async function submitLogin(event) {
  event.preventDefault();
  const form = $('#login-form'); if (!form.reportValidity()) return;
  try {
    const result = await authApi('/api/v2/auth/login', { method: 'POST', body: JSON.stringify({ identifier: form.elements.identifier.value.trim(), password: form.elements.password.value }) });
    form.reset(); await showSignedIn(result.user, result.csrf_token); showToast(`Welcome back, ${result.user.full_name.split(' ')[0]}.`);
  } catch (error) { showToast(error.message, true); }
}

async function submitRegistration(event) {
  event.preventDefault();
  // Keep every registration UI update optional: a stale or partial template
  // must never prevent the request from being sent or strand the submit state.
  const button = $('#register-submit');
  const label = button ? $('.submit-label', button) : null;
  const spinner = button ? $('.button-spinner', button) : null;
  const form = $('#register-form');
  const generalError = $('#register-error');
  const successMessage = $('#register-success');
  const setLoading = (active, text) => {
    if (button) {
      button.disabled = active;
      if (active) button.setAttribute('aria-busy', 'true');
      else button.removeAttribute('aria-busy');
    }
    if (label) label.textContent = text;
    else if (button) button.textContent = text;
    spinner?.classList.toggle('hidden', !active);
  };
  try {
    setLoading(true, 'Checking details…');
    if (generalError) generalError.textContent = '';
    if (successMessage) successMessage.textContent = '';
    if (!form) throw new Error('Registration form could not be loaded. Refresh the page and try again.');
    for (let step = 0; step < registrationSteps.length; step++) {
      if (!await validateRegisterStep(step)) return;
    }
    setLoading(true, 'Creating account…');
    const result = await authApi('/api/v2/auth/register', { method: 'POST', body: new FormData(form) });
    if (!result?.user?.user_id || !result.csrf_token) throw new Error('Registration response was incomplete. Please sign in or try again.');
    state.csrfToken = result.csrf_token;
    const welcome = `Account created successfully. Welcome to Sentinel, ${result.user.full_name.split(' ')[0]}.`;
    if (successMessage) successMessage.textContent = welcome;
    form.reset();
    const avatarPreview = $('#avatar-preview'); if (avatarPreview) setAvatarPreview(avatarPreview, null);
    showToast(welcome);
    try {
      showSignedIn(result.user, result.csrf_token);
      changeView('pretransaction');
    } catch (uiError) {
      console.error('Account registration succeeded, but dashboard rendering failed.', uiError);
      if (generalError) generalError.textContent = 'Account created successfully. Refresh the page to open your dashboard.';
    }
  } catch (error) {
    const fieldErrors = error.payload?.field_errors || {};
    const knownFields = [...registrationSteps.flat(), 'avatar'];
    const firstField = knownFields.find(name => fieldErrors[name]);
    for (const [name, message] of Object.entries(fieldErrors)) {
      if (knownFields.includes(name) || name === 'preferred_categories') setRegistrationState(name, 'invalid', message);
    }
    const message = error.message || 'Registration could not be completed. Please try again.';
    if (generalError) generalError.textContent = firstField ? '' : message;
    else showToast(message, true);
    if (firstField) focusRegistrationField(firstField);
  } finally {
    setLoading(false, 'Create account');
  }
}

async function loadRecoveryStatus() {
  const note = $('#recovery-config-note');
  if (!note) return;
  note.textContent = 'Checking password reset email setup…';
  note.classList.remove('error');
  try {
    const result = await api('/api/v2/auth/recovery-status');
    note.textContent = result.message;
    note.classList.toggle('error', !result.configured);
  } catch {
    note.textContent = 'Email setup status could not be checked. You can still request a reset link.';
    note.classList.add('error');
  }
}

async function submitForgotPassword(event) {
  event.preventDefault();
  const form = $('#forgot-form');
  if (!form || !form.reportValidity()) return;
  const button = $('#forgot-submit');
  const label = button ? $('.submit-label', button) : null;
  const spinner = button ? $('.button-spinner', button) : null;
  const message = $('#forgot-message');
  if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
  if (label) label.textContent = 'Sending…';
  spinner?.classList.remove('hidden');
  if (message) { message.textContent = ''; message.classList.remove('error'); }
  try {
    const result = await authApi('/api/v2/auth/forgot-password', { method: 'POST', body: JSON.stringify({ email: form.elements.email.value.trim() }) });
    if (message) message.textContent = result.message;
    form.reset();
  } catch (error) {
    if (message) { message.textContent = error.message || 'Password reset could not be requested.'; message.classList.add('error'); }
  } finally {
    if (button) { button.disabled = false; button.removeAttribute('aria-busy'); }
    if (label) label.textContent = 'Send reset link';
    spinner?.classList.add('hidden');
  }
}

async function submitResetPassword(event) {
  event.preventDefault(); const form = $('#reset-form'); if (!form.reportValidity()) return;
  try {
    const result = await authApi('/api/v2/auth/reset-password', { method: 'POST', body: JSON.stringify({ token: $('#reset-token').value, password: form.elements.password.value, confirm_password: form.elements.confirm_password.value }) });
    history.replaceState(null, '', location.pathname); state.resetToken = ''; form.reset(); showAuthPanel('login'); showToast(result.message);
  } catch (error) { $('#reset-error').textContent = error.message; }
}

function populateSettings() {
  if (!state.user) return;
  const form = $('#settings-form'); const user = state.user;
  for (const field of ['full_name', 'email', 'phone', 'monthly_spending_range', 'primary_city']) form.elements[field].value = user[field] || '';
  $('#preferred-currency').value = user.currency_code || 'INR';
  $('#settings-username').value = user.username;
  $$('input[name="preferred_categories"]', form).forEach(input => { input.checked = user.preferred_categories.includes(input.value); });
  setAvatarPreview($('#settings-avatar-preview'), user.avatar_url ? `${user.avatar_url}?v=${encodeURIComponent(user.updated_at || '')}` : null);
}

async function submitCurrencyPreference(event) {
  event.preventDefault();
  const form = $('#currency-preference-form');
  if (!form.reportValidity()) return;
  const button = $('#save-currency-button');
  const message = $('#currency-preference-message');
  const spinner = button.querySelector('.button-spinner');
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  spinner?.classList.remove('hidden');
  message.classList.remove('is-error');
  message.textContent = 'Saving your currency preference…';
  try {
    const user = state.user;
    const profile = new FormData();
    for (const field of ['full_name', 'email', 'phone', 'monthly_spending_range', 'primary_city']) profile.set(field, user[field] || '');
    for (const category of user.preferred_categories || []) profile.append('preferred_categories', category);
    profile.set('currency_code', form.elements.currency_code.value);
    const result = await authApi('/api/v2/profile/settings', { method: 'PATCH', body: profile });
    renderAccount(result.user);
    populateSettings();
    await loadCurrencyRates();
    await loadOverview();
    await loadPreHistory();
    message.textContent = `Preferred currency saved as ${result.user.currency_code}. Dashboard totals, transaction history, analytics, and reports now use this display currency. Original transaction amounts are unchanged.`;
  } catch (error) {
    message.classList.add('is-error');
    message.textContent = error.message || 'Your currency preference could not be saved. Try again.';
  } finally {
    button.disabled = false;
    button.removeAttribute('aria-busy');
    spinner?.classList.add('hidden');
  }
}

async function submitSettings(event) {
  event.preventDefault(); const form = $('#settings-form'); if (!form.reportValidity()) return;
  const categories = $$('input[name="preferred_categories"]:checked', form);
  if (categories.length < 1 || categories.length > 5) { showToast('Choose between one and five preferred categories.', true); return; }
  try {
    const result = await authApi('/api/v2/profile/settings', { method: 'PATCH', body: new FormData(form) });
    renderAccount(result.user); populateSettings(); await loadCurrencyRates(); await loadOverview(); void loadPreHistory(); showToast('Profile settings saved.');
  } catch (error) { $('#settings-error').textContent = error.message; }
}

async function submitPasswordChange(event) {
  event.preventDefault(); const form = $('#change-password-form'); if (!form.reportValidity()) return;
  if (form.elements.new_password.value !== form.elements.confirm_password.value) { $('#password-change-error').textContent = 'New passwords do not match.'; return; }
  try {
    const result = await authApi('/api/v2/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password: form.elements.current_password.value, new_password: form.elements.new_password.value, confirm_password: form.elements.confirm_password.value }) });
    state.csrfToken = result.csrf_token; form.reset(); $('#password-change-error').textContent = ''; showToast(result.message);
  } catch (error) { $('#password-change-error').textContent = error.message; }
}

async function signOut() {
  try { await authApi('/api/v2/auth/logout', { method: 'POST', body: JSON.stringify({}) }); }
  catch (error) { showToast(error.message, true); return; }
  state.user = null;
  try { state.csrfToken = await loadCsrfToken(); }
  catch { state.csrfToken = ''; }
  $('#logout-confirm').classList.add('hidden');
  $('#app-shell').classList.add('hidden'); $('#auth-gate').classList.remove('hidden'); showAuthPanel('login');
  showToast('You have signed out.');
}

function renderSecurityOverview(data) {
  const alertList = $('#guardian-alert-list');
  $('#guardian-unread-count').textContent = `${formatNumber(data.unread_alerts)} unread`;
  $('#security-email-enabled').checked = Boolean(data.email_notifications_enabled);
  if (!data.alerts?.length) alertList.innerHTML = '<div class="inline-empty">No Guardian alerts have been created from your saved assessments.</div>';
  else alertList.innerHTML = data.alerts.map(alert => `<article class="guardian-row ${alert.read_at ? 'is-read' : ''}"><span class="guardian-severity guardian-${escapeHtml(alert.severity)}"></span><div class="guardian-copy"><strong>${escapeHtml(alert.title)}</strong><p>${escapeHtml(alert.summary)}</p><small>${escapeHtml(formatDate(alert.created_at))} · ${escapeHtml(alert.source)}${alert.email_sent_at ? ' · email sent' : ''}</small></div><button type="button" class="text-button" data-alert-read="${Number(alert.alert_id)}" data-read="${alert.read_at ? 'true' : 'false'}">${alert.read_at ? 'Mark unread' : 'Mark read'}</button></article>`).join('');
  const sessions = $('#security-session-list');
  if (!data.sessions?.length) sessions.innerHTML = '<div class="inline-empty">No active session records.</div>';
  else sessions.innerHTML = data.sessions.map(item => `<article class="security-record"><div><strong>${item.is_current ? 'This device' : 'Other session'}</strong><small>${escapeHtml(item.user_agent || 'Browser not identified')}</small><small>${escapeHtml(item.ip_prefix || 'Network unavailable')} · Last active ${escapeHtml(formatDate(item.last_seen_at || item.created_at))}</small></div>${item.is_current ? '<span class="current-session-tag">Current</span>' : `<button type="button" class="button button-secondary session-revoke" data-session-id="${escapeHtml(item.session_hash)}">Revoke</button>`}</article>`).join('');
  const loginList = $('#login-history-list');
  if (!data.login_history?.length) loginList.innerHTML = '<div class="inline-empty">No login events are recorded yet.</div>';
  else loginList.innerHTML = data.login_history.map(item => `<article class="security-record login-event"><div><strong class="${item.event_type === 'login_success' ? 'login-ok' : 'login-failed'}">${item.event_type === 'login_success' ? 'Successful login' : 'Failed sign-in attempt'}</strong><small>${escapeHtml(item.user_agent || 'Browser not identified')}</small><small>${escapeHtml(item.ip_prefix || 'Network unavailable')} · ${escapeHtml(formatDate(item.created_at))}</small></div></article>`).join('');
}

async function loadSecurityCenter() {
  $('#security-action-status').textContent = 'Loading your account security information…';
  try { renderSecurityOverview(await authApi('/api/v2/security/overview')); $('#security-action-status').textContent = ''; }
  catch (error) {
    $('#guardian-alert-list').innerHTML = '<div class="inline-empty">Security alerts could not be loaded. Use refresh to try again.</div>';
    $('#security-session-list').innerHTML = '<div class="inline-empty">Session information is unavailable.</div>';
    $('#login-history-list').innerHTML = '<div class="inline-empty">Login history is unavailable.</div>';
    $('#security-action-status').textContent = error.message;
    showToast(error.message, true);
  }
}

function renderWebsiteResult(result) {
  const container = $('#website-analysis-result');
  const tone = result.verdict === 'High Risk' ? 'risk-high' : result.verdict === 'Suspicious' ? 'risk-medium' : 'risk-low';
  const indicators = result.heuristic_indicators?.length
    ? `<ul>${result.heuristic_indicators.map(item => `<li>${escapeHtml(item.label)}</li>`).join('')}</ul>`
    : '<p>No configured URL heuristics were raised.</p>';
  const intel = result.threat_intelligence?.available
    ? `${escapeHtml(result.threat_intelligence.source)} · ${result.threat_intelligence.threat_match ? 'verified threat-list match' : 'no domain-origin threat-list match (not proof of safety)'}`
    : `Verified reputation unavailable (${escapeHtml(result.threat_intelligence?.status || 'not checked')}).`;
  const redirectHelp = { blocked_private_target: 'A redirect pointed to a private or reserved network address and was blocked.', unavailable: 'The public redirect destination did not respond in time or could not be checked.', redirect_limit: 'The redirect chain exceeded the scanner limit.', checked: 'Public redirect destinations were checked.' };
  container.innerHTML = `<div class="website-verdict"><span class="risk-pill ${tone}">${escapeHtml(result.verdict)}</span><strong>${escapeHtml(result.hostname)}</strong><span>Heuristic score ${Number(result.heuristic_score)}/100</span></div><p>${escapeHtml(result.interpretation)}</p><div class="website-result-section"><strong>Heuristic indicators</strong>${indicators}</div><div class="website-result-section"><strong>Redirect inspection</strong><p>${escapeHtml(result.redirect_check.status)}${result.redirect_check.redirect_count ? ` · ${Number(result.redirect_check.redirect_count)} redirect(s)` : ''}${result.redirect_check.http_status ? ` · HTTP ${Number(result.redirect_check.http_status)}` : ''}</p><small>${escapeHtml(redirectHelp[result.redirect_check.status] || 'Redirect inspection status is reported by the scanner.')}</small></div><div class="website-result-section"><strong>Threat intelligence</strong><p>${intel}</p></div>`;
}

async function submitWebsiteAnalysis(event) {
  event.preventDefault();
  const form = $('#website-analysis-form'); if (!form.reportValidity()) return;
  const button = $('#website-analysis-submit');
  button.disabled = true; button.textContent = 'Checking…';
  $('#website-analysis-result').innerHTML = '<span>Checking URL patterns and safe public redirects…</span>';
  try {
    const result = await authApi('/api/v2/security/analyze-website', { method: 'POST', body: JSON.stringify({ url: form.elements.url.value.trim() }) });
    renderWebsiteResult(result);
  } catch (error) {
    $('#website-analysis-result').innerHTML = `<p class="website-error">${escapeHtml(error.message)}${error.status === 429 ? ' Please wait before trying again.' : error.status >= 500 ? ' The scanner is temporarily unavailable; try again shortly.' : ''}</p>`;
  } finally { button.disabled = false; button.textContent = 'Analyze URL'; }
}

function changeView(name) {
  $$('.view').forEach(view => view.classList.toggle('active', view.id === `view-${name}`));
  $$('.nav-link').forEach(link => link.classList.toggle('active', link.dataset.view === name && !link.dataset.securityTarget));
  const titles = { overview: 'Dashboard', pretransaction: 'Transaction Analysis', history: 'Transaction History', risk: 'Risk Intelligence', spending: 'Spending Analytics', security: 'Security Center', reports: 'Reports', settings: 'Settings / My Account' };
  $('#breadcrumb-current').textContent = titles[name] || titles.overview;
  $('#sidebar').classList.remove('open');
  if (name === 'overview') loadOverview();
  if (name === 'history' || name === 'pretransaction') loadPreHistory();
  if (['risk', 'spending', 'security', 'reports'].includes(name)) loadOverview();
  if (name === 'security') loadSecurityCenter();
    if (name === 'settings') { populateSettings(); }
    if (name === 'overview') $$('.period-tabs [data-activity-period]').forEach(button => button.classList.toggle('active', button.dataset.activityPeriod === state.activityPeriod));
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function openSecuritySection(targetId, navLink = null) {
  changeView('security');
  if (navLink) {
    $$('.nav-link').forEach(link => link.classList.remove('active'));
    navLink.classList.add('active');
  }
  document.getElementById(targetId)?.scrollIntoView({ block: 'center' });
}

document.addEventListener('DOMContentLoaded', () => {
  const todayLabel = $('#today-label');
  if (todayLabel) todayLabel.textContent = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' }).format(new Date());
  $$('[data-activity-period]').forEach(button => button.addEventListener('click', () => {
    state.activityPeriod = button.dataset.activityPeriod;
    $$('[data-activity-period]').forEach(item => item.classList.toggle('active', item === button));
    if (state.analytics) renderCharts(state.analytics);
  }));
  const dashboardDate = $('#dashboard-date');
  if (dashboardDate) dashboardDate.textContent = new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric' }).format(new Date());
  createFeatureForm();
  const pretransactionForm = $('#pretransaction-form');
  if (pretransactionForm?.elements.transaction_time) pretransactionForm.elements.transaction_time.value = localDateTimeValue();
  initializeAuth();
  showAuthPanel('login');
  $$('[data-auth-view]').forEach(button => button.addEventListener('click', () => showAuthPanel(button.dataset.authView)));
  bindSelector('#login-form', 'submit', submitLogin);
  const registerForm = $('#register-form');
  bindEvent(registerForm, 'submit', submitRegistration);
  bindSelector('#register-next', 'click', async () => {
    const button = $('#register-next');
    button.disabled = true;
    try { if (await validateRegisterStep(state.registerStep)) setRegisterStep(state.registerStep + 1); }
    finally { button.disabled = false; }
  });
  bindSelector('#register-back', 'click', () => setRegisterStep(state.registerStep - 1));
  bindEvent(registerForm, 'input', event => {
    const name = event.target.name;
    if (!registrationSteps.flat().includes(name)) return;
    if (name === 'password') { updatePasswordStrength(); return; }
    if (name === 'confirm_password') { validateRegistrationField(name, Boolean(event.target.value)); return; }
    if (name === 'email' || name === 'username') {
      const error = localRegistrationError(name);
      if (error) {
        const entry = state.availability[name]; clearTimeout(entry.timer); entry.seq++; entry.status = 'invalid';
        setRegistrationState(name, 'invalid', error);
      } else scheduleAvailabilityCheck(name);
      return;
    }
    validateRegistrationField(name, Boolean(event.target.value));
  });
  bindEvent(registerForm, 'change', event => {
    if (event.target.name === 'preferred_categories') validateRegistrationField('preferred_categories', true);
    else if (event.target.name === 'monthly_spending_range') validateRegistrationField('monthly_spending_range', true);
  });
  bindEvent(registerForm, 'focusout', event => {
    const name = event.target.name;
    if (registrationSteps.flat().includes(name)) validateRegistrationField(name, true);
  });
  $$('[data-password-toggle]').forEach(button => button.addEventListener('click', () => {
    const input = document.getElementById(button.dataset.passwordToggle);
    if (!input) { console.warn(`[Sentinel] Password input #${button.dataset.passwordToggle} is missing.`); return; }
    const visible = input.type === 'password';
    input.type = visible ? 'text' : 'password';
    button.setAttribute('aria-pressed', String(visible));
    button.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
  }));
  bindEvent(registerForm?.elements.avatar, 'change', event => {
    const file = event.target.files[0];
    setAvatarPreview($('#avatar-preview'), file ? URL.createObjectURL(file) : null);
    if (!file) setRegistrationState('avatar', 'idle', '');
    else if (file.size > 2 * 1024 * 1024) setRegistrationState('avatar', 'invalid', 'Profile pictures must be 2 MB or smaller.');
    else if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) setRegistrationState('avatar', 'invalid', 'Choose a JPEG, PNG, or WEBP image.');
    else setRegistrationState('avatar', 'valid', 'Image ready to upload.');
  }, '#register-form avatar');
  bindSelector('#settings-avatar', 'change', event => {
    const file = event.target.files[0]; if (file) setAvatarPreview($('#settings-avatar-preview'), URL.createObjectURL(file));
  });
  bindSelector('#forgot-form', 'submit', submitForgotPassword);
  bindSelector('#reset-form', 'submit', submitResetPassword);
  bindSelector('#settings-form', 'submit', submitSettings);
  bindSelector('#currency-preference-form', 'submit', submitCurrencyPreference);
  bindSelector('#change-password-form', 'submit', submitPasswordChange);
  for (const button of [$('#logout-button'), $('#sidebar-logout-button')].filter(Boolean)) button.addEventListener('click', () => $('#logout-confirm').classList.remove('hidden'));
  bindSelector('#cancel-logout', 'click', () => $('#logout-confirm').classList.add('hidden'));
  bindSelector('#confirm-logout', 'click', signOut);
  bindSelector('#logout-confirm', 'click', event => { if (event.target === $('#logout-confirm')) $('#logout-confirm').classList.add('hidden'); });
  document.addEventListener('keydown', event => { if (event.key === 'Escape') $('#logout-confirm').classList.add('hidden'); });
  $$('.nav-link').forEach(link => link.addEventListener('click', () => {
    if (link.dataset.securityTarget) openSecuritySection(link.dataset.securityTarget, link);
    else changeView(link.dataset.view);
  }));
  $$('[data-security-target]:not(.nav-link)').forEach(button => button.addEventListener('click', () => openSecuritySection(button.dataset.securityTarget)));
  $$('[data-go]').forEach(button => button.addEventListener('click', () => changeView(button.dataset.go)));
  $('a.brand:not(.auth-brand)')?.addEventListener('click', event => { event.preventDefault(); changeView('overview'); });
  bindSelector('#prediction-form', 'submit', submitPrediction);
  bindSelector('#pretransaction-form', 'submit', submitPretransaction);
  bindSelector('#request-device-gps', 'click', requestDeviceLocation);
  bindSelector('#website-analysis-form', 'submit', submitWebsiteAnalysis);
  bindSelector('#security-email-enabled', 'change', async event => {
    const control = event.currentTarget; const previous = !control.checked;
    control.disabled = true; $('#security-action-status').textContent = 'Saving email preference…';
    try {
      await authApi('/api/v2/security/email-notifications', { method: 'PATCH', body: JSON.stringify({ enabled: control.checked }) });
      $('#security-action-status').textContent = 'Email notification preference saved.';
    } catch (error) {
      control.checked = previous; $('#security-action-status').textContent = error.message;
    } finally { control.disabled = false; }
  });
  document.addEventListener('click', async event => {
    const alertButton = event.target.closest('[data-alert-read]');
    const revokeButton = event.target.closest('[data-session-id]');
    if (alertButton) {
      const read = alertButton.dataset.read !== 'true'; alertButton.disabled = true;
      $('#security-action-status').textContent = 'Updating alert…';
      try {
        await authApi(`/api/v2/guardian/alerts/${encodeURIComponent(alertButton.dataset.alertRead)}/read`, { method: 'POST', body: JSON.stringify({ read }) });
        await loadSecurityCenter(); $('#security-action-status').textContent = `Alert marked ${read ? 'read' : 'unread'}.`;
      } catch (error) { alertButton.disabled = false; $('#security-action-status').textContent = error.message; }
    } else if (revokeButton) {
      if (!window.confirm('Revoke this other session? That device will need to sign in again.')) return;
      revokeButton.disabled = true; $('#security-action-status').textContent = 'Revoking session…';
      try {
        await authApi(`/api/v2/security/sessions/${encodeURIComponent(revokeButton.dataset.sessionId)}`, { method: 'DELETE' });
        await loadSecurityCenter(); $('#security-action-status').textContent = 'Session revoked.';
      } catch (error) { revokeButton.disabled = false; $('#security-action-status').textContent = error.message; }
    }
  });
  bindSelector('#pretransaction-form', 'reset', () => setTimeout(() => {
    state.deviceLocationLookupSequence++;
    clearDeviceLocation();
    setGpsPermission('not_requested', 'Location permission has not been requested.');
    const locationButton = $('#request-device-gps');
    if (locationButton) { locationButton.disabled = false; locationButton.textContent = 'Allow Location Access'; }
    $('#location-score').textContent = 'Unavailable'; $('#location-score-fill').style.width = '0%';
    $('#location-summary').textContent = 'No device location comparison yet.';
    $('#location-indicators').innerHTML = '<li>Location comparison is optional.</li>';
  }, 0));
  bindSelector('#refresh-pre-history', 'click', loadPreHistory);
  bindSelector('#pre-page-prev', 'click', () => { if (state.prePage > 0) { state.prePage--; loadPreHistory(); } });
  bindSelector('#pre-page-next', 'click', () => { if ((state.prePage + 1) * state.prePageSize < state.preTotal) { state.prePage++; loadPreHistory(); } });
  bindSelector('#account-page-prev', 'click', () => { if (state.prePage > 0) { state.prePage--; loadPreHistory(); } });
  bindSelector('#account-page-next', 'click', () => { if ((state.prePage + 1) * state.prePageSize < state.preTotal) { state.prePage++; loadPreHistory(); } });
  bindSelector('#account-history-search', 'input', renderAccountHistoryRows);
  bindSelector('#refresh-account-history', 'click', loadPreHistory);
  bindSelector('#sidebar-collapse', 'click', () => {
    const collapsed = $('#app-shell').classList.toggle('sidebar-collapsed');
    $('#sidebar-collapse').setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    $('#sidebar-collapse').title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
  });
  bindSelector('#prediction-form', 'input', event => {
    if (state.demoToken && event.target.matches('input')) {
      state.demoToken = null;
      $('#demo-status').textContent = 'Values changed; dataset-label comparison disabled.';
      $('#demo-comparison').classList.add('hidden');
    }
  });
  bindSelector('#prediction-form', 'reset', () => setTimeout(() => {
    state.demoToken = null;
    $('#demo-status').textContent = 'Load an actual transaction from the Kaggle dataset.';
    $('#result-content').classList.add('hidden'); $('#result-placeholder').classList.remove('hidden');
    $('#demo-comparison').classList.add('hidden');
  }, 0));
  $$('[data-sample]').forEach(button => button.addEventListener('click', () => loadDemoSample(button.dataset.sample)));
  bindSelector('#menu-toggle', 'click', () => $('#sidebar').classList.toggle('open'));
  document.addEventListener('click', event => { if (window.innerWidth <= 800 && !event.target.closest('#sidebar') && !event.target.closest('#menu-toggle')) $('#sidebar').classList.remove('open'); });
});

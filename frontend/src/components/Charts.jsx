import { Chart as ChartJS, CategoryScale, LinearScale, PointElement, LineElement, BarElement, ArcElement, Tooltip, Legend, Filler } from 'chart.js'
import { Line, Doughnut, Bar } from 'react-chartjs-2'

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, BarElement, ArcElement, Tooltip, Legend, Filler)

const PALETTE = ['#38bdf8', '#f87171', '#fbbf24', '#34d399', '#a78bfa', '#fb923c', '#22d3ee', '#f472b6']

const baseOpts = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: { legend: { labels: { color: '#7d8fa3', font: { size: 11 } } } },
  scales: {
    x: { ticks: { color: '#7d8fa3', font: { size: 10 } }, grid: { color: '#1b2836' } },
    y: { ticks: { color: '#7d8fa3', font: { size: 10 } }, grid: { color: '#1b2836' }, beginAtZero: true },
  },
}

export function ActivityLine({ data }) {
  const chart = {
    labels: data.labels,
    datasets: [
      {
        label: 'Suspicious events',
        data: data.suspicious,
        borderColor: '#f87171',
        backgroundColor: 'rgba(248,113,113,0.15)',
        fill: true, tension: 0.35, pointRadius: 2, borderWidth: 2,
      },
      {
        label: 'Total events',
        data: data.total,
        borderColor: '#38bdf8',
        backgroundColor: 'rgba(56,189,248,0.08)',
        fill: true, tension: 0.35, pointRadius: 2, borderWidth: 2,
      },
    ],
  }
  return <div className="chart-wrap"><Line data={chart} options={baseOpts} /></div>
}

const STATUS_COLORS = {
  open: '#fbbf24', awaiting_approval: '#fb923c', approved: '#38bdf8',
  executed: '#a78bfa', verified: '#34d399', rejected: '#64748b',
}

export function StatusDoughnut({ data }) {
  const entries = Object.entries(data || {}).filter(([, v]) => v > 0)
  const chart = {
    labels: entries.map(([k]) => k.replace(/_/g, ' ')),
    datasets: [{
      data: entries.map(([, v]) => v),
      backgroundColor: entries.map(([k]) => STATUS_COLORS[k] || '#38bdf8'),
      borderColor: '#121a24', borderWidth: 2, hoverOffset: 6,
    }],
  }
  return <div className="chart-wrap"><Doughnut data={chart} options={{ ...baseOpts, cutout: '62%', plugins: { ...baseOpts.plugins, legend: { position: 'right', labels: { color: '#7d8fa3', font: { size: 11 }, boxWidth: 10 } } } }} /></div>
}

export function TypeBar({ data }) {
  const entries = Object.entries(data || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1])
  const chart = {
    labels: entries.map(([k]) => k.replace(/_/g, ' ')),
    datasets: [{
      label: 'Incidents',
      data: entries.map(([, v]) => v),
      backgroundColor: entries.map((_, i) => PALETTE[i % PALETTE.length] + 'cc'),
      borderRadius: 6, borderSkipped: false, maxBarThickness: 34,
    }],
  }
  return <div className="chart-wrap"><Bar data={chart} options={{ ...baseOpts, indexAxis: 'y', scales: { x: baseOpts.scales.x, y: { ...baseOpts.scales.y, grid: { display: false } } } }} /></div>
}

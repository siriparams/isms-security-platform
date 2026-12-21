import { ChangeDetectorRef, Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import {
  HttpClient,
  HttpClientModule,
  HttpHeaders,
  HttpParams
} from '@angular/common/http';
import { Router, RouterLink, RouterLinkActive } from '@angular/router';

interface CountItem {
  label: string;
  count: number;
}

interface FeatureReport {
  feature: string;
  total_checks: number;
  passed: number;
  failed: number;
  not_assessed: number;
}

interface TrendItem {
  period: string;
  total_audits: number;
  passed_audits: number;
  failed_audits: number;
}

interface RecentAudit {
  audit_id: string;
  asset_id: number;
  hostname: string;
  operating_system: string;
  audit_timestamp: string | null;
  status: string;
  passed_count: number;
  failed_count: number;
  total_checks: number;
}

interface ReportsData {
  generated_at: string;
  date_range: { from: string | null; to: string | null };
  systems: { total: number; windows: number; linux: number; other: number };
  os_distribution: CountItem[];
  parameter_storage: CountItem[];
  audits: {
    total: number;
    assets_audited: number;
    passed: number;
    failed: number;
    mixed: number;
    checks_passed: number;
    checks_failed: number;
    checks_not_assessed: number;
  };
  severity_alerts: CountItem[];
  endpoint_alerts: CountItem[];
  feature_reports: FeatureReport[];
  audit_trend: TrendItem[];
  recent_audits: RecentAudit[];
}

@Component({
  selector: 'app-reports',
  standalone: true,
  imports: [CommonModule, FormsModule, HttpClientModule, RouterLink, RouterLinkActive],
  templateUrl: './reports.html',
  styleUrl: './reports.css'
})
export class Reports implements OnInit {
  private readonly apiUrl = 'http://127.0.0.1:5000';

  username = localStorage.getItem('username') || 'User';
  fromDate = '';
  toDate = '';
  selectedFeature = 'ALL';
  loading = false;
  error = '';
  lastUpdated = '';

  report: ReportsData = this.emptyReport();

  constructor(
    private http: HttpClient,
    private router: Router,
    private cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    this.loadReports();
  }

  private emptyReport(): ReportsData {
    return {
      generated_at: '',
      date_range: { from: null, to: null },
      systems: { total: 0, windows: 0, linux: 0, other: 0 },
      os_distribution: [],
      parameter_storage: [],
      audits: {
        total: 0,
        assets_audited: 0,
        passed: 0,
        failed: 0,
        mixed: 0,
        checks_passed: 0,
        checks_failed: 0,
        checks_not_assessed: 0
      },
      severity_alerts: [],
      endpoint_alerts: [],
      feature_reports: [],
      audit_trend: [],
      recent_audits: []
    };
  }

  loadReports(): void {
    const token = localStorage.getItem('token');
    if (!token) {
      this.loading = false;
      this.error = 'Your session is missing. Please log in again.';
      this.cdr.detectChanges();
      this.router.navigate(['/login']);
      return;
    }

    let params = new HttpParams();
    if (this.fromDate) params = params.set('from', this.fromDate);
    if (this.toDate) params = params.set('to', this.toDate);

    this.loading = true;
    this.error = '';
    this.cdr.detectChanges();

    const headers = new HttpHeaders({ Authorization: `Bearer ${token}` });

    this.http.get<Partial<ReportsData>>(
      `${this.apiUrl}/reports/summary`,
      { headers, params }
    ).subscribe({
      next: (response) => {
        console.log('Reports API response received:', response);

        const defaults = this.emptyReport();
        this.report = {
          ...defaults,
          ...response,
          date_range: response?.date_range ?? defaults.date_range,
          systems: { ...defaults.systems, ...(response?.systems ?? {}) },
          audits: { ...defaults.audits, ...(response?.audits ?? {}) },
          os_distribution: Array.isArray(response?.os_distribution) ? response.os_distribution : [],
          parameter_storage: Array.isArray(response?.parameter_storage) ? response.parameter_storage : [],
          severity_alerts: Array.isArray(response?.severity_alerts) ? response.severity_alerts : [],
          endpoint_alerts: Array.isArray(response?.endpoint_alerts) ? response.endpoint_alerts : [],
          feature_reports: Array.isArray(response?.feature_reports) ? response.feature_reports : [],
          audit_trend: Array.isArray(response?.audit_trend) ? response.audit_trend : [],
          recent_audits: Array.isArray(response?.recent_audits) ? response.recent_audits : []
        } as ReportsData;

        this.lastUpdated = new Date().toLocaleString();
        this.loading = false;
        this.error = '';
        this.cdr.detectChanges();
      },
      error: (err) => {
        console.error('Reports loading error:', err);
        this.loading = false;

        if (err.status === 401) {
          localStorage.removeItem('token');
          localStorage.removeItem('username');
          this.error = 'Your session has expired. Please log in again.';
          this.cdr.detectChanges();
          this.router.navigate(['/login']);
          return;
        }

        this.error = err.status === 0
          ? 'Cannot connect to Flask. Make sure the backend is running on port 5000.'
          : (err.error?.message || err.error?.error || `Could not load reports (HTTP ${err.status}). Check the Flask terminal.`);

        this.cdr.detectChanges();
      }
    });
  }

  resetDateFilter(): void {
    this.fromDate = '';
    this.toDate = '';
    this.loadReports();
  }

  get visibleFeatures(): FeatureReport[] {
    if (this.selectedFeature === 'ALL') return this.report.feature_reports;
    return this.report.feature_reports.filter(item => item.feature === this.selectedFeature);
  }

  get featureOptions(): string[] {
    return this.report.feature_reports.map(item => item.feature);
  }

  get highCriticalCount(): number {
    return this.report.severity_alerts
      .filter(item => ['HIGH', 'CRITICAL'].includes(String(item.label).toUpperCase()))
      .reduce((total, item) => total + Number(item.count || 0), 0);
  }

  get maxTrendCount(): number {
    return Math.max(1, ...this.report.audit_trend.map(item => Number(item.total_audits || 0)));
  }

  get maxSeverityCount(): number {
    return Math.max(1, ...this.report.severity_alerts.map(item => Number(item.count || 0)));
  }

  get maxParameterCount(): number {
    return Math.max(1, ...this.report.parameter_storage.map(item => Number(item.count || 0)));
  }

  barWidth(value: number, max: number): number {
    return value <= 0 ? 0 : Math.max(3, Math.round((value / max) * 100));
  }

  exportCsv(): void {
    const rows: string[][] = [
      ['ISMS REPORTS'],
      ['Generated', this.lastUpdated || new Date().toLocaleString()],
      ['From', this.fromDate || 'All time'],
      ['To', this.toDate || 'All time'],
      [],
      ['SYSTEMS'],
      ['Metric', 'Count'],
      ['Total systems', String(this.report.systems.total)],
      ['Windows systems', String(this.report.systems.windows)],
      ['Linux systems', String(this.report.systems.linux)],
      ['Other systems', String(this.report.systems.other)],
      [],
      ['AUDITS'],
      ['Total audits', String(this.report.audits.total)],
      ['Assets audited', String(this.report.audits.assets_audited)],
      ['Passed audits', String(this.report.audits.passed)],
      ['Failed audits', String(this.report.audits.failed)],
      ['Mixed audits', String(this.report.audits.mixed)],
      ['Checks passed', String(this.report.audits.checks_passed)],
      ['Checks failed', String(this.report.audits.checks_failed)],
      ['Checks not assessed', String(this.report.audits.checks_not_assessed)],
      [],
      ['PARAMETER STORAGE'],
      ['Parameter', 'Systems storing data'],
      ...this.report.parameter_storage.map(item => [item.label, String(item.count)]),
      [],
      ['FAILED CHECKS BY SEVERITY'],
      ['Severity', 'Count'],
      ...this.report.severity_alerts.map(item => [item.label, String(item.count)]),
      [],
      ['CURRENT ENDPOINT ALERTS'],
      ['Alert status', 'Systems'],
      ...this.report.endpoint_alerts.map(item => [item.label, String(item.count)]),
      [],
      ['FEATURE REPORT'],
      ['Feature', 'Total checks', 'Passed', 'Failed', 'Not assessed'],
      ...this.report.feature_reports.map(item => [
        item.feature,
        String(item.total_checks),
        String(item.passed),
        String(item.failed),
        String(item.not_assessed)
      ]),
      [],
      ['AUDIT TREND'],
      ['Period', 'Total audits', 'Passed audits', 'Failed audits'],
      ...this.report.audit_trend.map(item => [
        item.period,
        String(item.total_audits),
        String(item.passed_audits),
        String(item.failed_audits)
      ])
    ];

    const csv = rows
      .map(row => row.map(value => `"${String(value ?? '').replace(/"/g, '""')}"`).join(','))
      .join('\r\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `isms_reports_${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  }

  logout(): void {
    localStorage.removeItem('token');
    localStorage.removeItem('username');
    this.router.navigate(['/login']);
  }
}

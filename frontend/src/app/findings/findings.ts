import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink, RouterLinkActive } from '@angular/router';

interface AuditCheck {
  check_id: string;
  check_name: string;
  category?: string;
  expected_value?: string;
  observed_value?: string;
  status: string;
  severity?: string;
  evidence?: string;
}

interface AuditResult {
  audit_id: string;
  asset_id: number;
  hostname?: string;
  operating_system?: string;
  audit_profile?: string;
  audit_timestamp?: string;
  checks: AuditCheck[];
}

type CapaStatus = 'OPEN' | 'IN_PROGRESS' | 'RESOLVED';

interface Finding {
  key: string;
  asset_id: number;
  hostname: string;
  check_id: string;
  check_name: string;
  category: string;
  expected_value: string;
  observed_value: string;
  severity: string;
  evidence: string;
  audit_id: string;
  last_audit_status: string;
  corrective_action: string;
  preventive_action: string;
  status: CapaStatus;
  last_checked: string;
}

@Component({
  selector: 'app-findings',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, RouterLinkActive],
  templateUrl: './findings.html',
  styleUrl: './findings.css'
})
export class Findings implements OnInit {
  username = localStorage.getItem('username') || 'User';
  findings: Finding[] = [];
  loading = true;
  message = '';
  private readonly apiUrl = 'http://127.0.0.1:5000';
  private backendConnected = false;

  constructor(private router: Router) {}

  ngOnInit(): void {
    void this.loadFindings();
  }

  async loadFindings(): Promise<void> {
    this.loading = true;
    this.message = 'Loading saved findings...';

    // IMPORTANT: render browser-saved findings and audit results first.
    // The screen must not wait for PostgreSQL to respond before showing them.
    const byKey = new Map<string, Finding>();
    try {
      const rawSaved = localStorage.getItem('ismsFindingsCapa');
      const saved = rawSaved ? JSON.parse(rawSaved) : [];
      if (Array.isArray(saved)) {
        for (const item of saved) {
          if (item && item.key) {
            byKey.set(item.key, {
              ...item,
              corrective_action: item.corrective_action || '',
              preventive_action: item.preventive_action || '',
              status: this.normalizeStatus(item.status)
            });
          }
        }
      }
    } catch (error) {
      console.error('Could not read saved CAPA records:', error);
    }

    const auditKeys: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && /^auditResult_\d+$/.test(key)) auditKeys.push(key);
    }

    for (const key of auditKeys) {
      try {
        const raw = localStorage.getItem(key);
        if (!raw) continue;
        const audit = JSON.parse(raw) as AuditResult;
        if (!audit || !Array.isArray(audit.checks)) continue;

        const auditDescription = `${audit.operating_system || ''} ${audit.audit_profile || ''} ${audit.hostname || ''}`.toLowerCase();
        const isLinux = /linux|ubuntu|debian|fedora|centos|rhel|red hat|kali|opensuse|suse|alpine/.test(auditDescription);
        if (isLinux) {
          // Remove stale findings created by the earlier Windows-only rules on Linux assets.
          for (const [findingKey, finding] of byKey.entries()) {
            if (Number(finding.asset_id) === Number(audit.asset_id)) byKey.delete(findingKey);
          }
          continue;
        }

        for (const check of audit.checks) {
          const status = String(check.status || '').trim().toUpperCase();
          const findingKey = `${audit.asset_id}:${check.check_id}`;
          const existing = byKey.get(findingKey);
          const now = audit.audit_timestamp || new Date().toISOString();

          if (status === 'FAIL' || status === 'FAILED') {
            byKey.set(findingKey, {
              key: findingKey,
              asset_id: audit.asset_id,
              hostname: audit.hostname || `Asset ${audit.asset_id}`,
              check_id: check.check_id,
              check_name: check.check_name || check.check_id,
              category: check.category || 'General',
              expected_value: check.expected_value || 'Not specified',
              observed_value: check.observed_value || 'Not collected',
              severity: check.severity || 'Not specified',
              evidence: check.evidence || 'The audit rule reported a failure.',
              audit_id: audit.audit_id || '',
              last_audit_status: status,
              corrective_action: existing?.corrective_action || '',
              preventive_action: existing?.preventive_action || '',
              status: existing?.status === 'IN_PROGRESS' ? 'IN_PROGRESS' : 'OPEN',
              last_checked: now
            });
          } else if (status === 'PASS' || status === 'PASSED') {
            if (existing) {
              byKey.set(findingKey, {
                ...existing,
                last_audit_status: 'PASS',
                status: 'RESOLVED',
                last_checked: now,
                audit_id: audit.audit_id || existing.audit_id
              });
            }
          } else if (existing) {
            // NOT ASSESSED is not proof that a previous finding has been fixed.
            byKey.set(findingKey, {
              ...existing,
              last_audit_status: status || 'NOT ASSESSED',
              last_checked: now,
              audit_id: audit.audit_id || existing.audit_id
            });
          }
        }
      } catch (error) {
        console.warn(`Skipping unreadable audit record ${key}:`, error);
      }
    }

    this.findings = Array.from(byKey.values()).sort((a, b) => {
      const order: Record<CapaStatus, number> = { OPEN: 0, IN_PROGRESS: 1, RESOLVED: 2 };
      return order[this.normalizeStatus(a.status)] - order[this.normalizeStatus(b.status)] ||
        (a.hostname || '').localeCompare(b.hostname || '');
    });
    this.persistLocal();
    this.loading = false;
    this.message = this.findings.length
      ? ''
      : (auditKeys.length
        ? 'There are no failed checks in the saved audit results. Run a new audit if you expected findings.'
        : 'No saved audit results were found in this browser. Run an endpoint audit first.');

    // Sync after the page has rendered. A slow/unavailable backend will not blank the page.
    try {
      const databaseRows = await this.fetchCapaWithTimeout();
      this.backendConnected = true;
      const merged = new Map<string, Finding>();

      // Start with database records so saved actions from PostgreSQL are retained.
      for (const item of databaseRows) {
        if (item && item.key) {
          merged.set(item.key, {
            ...item,
            corrective_action: item.corrective_action || '',
            preventive_action: item.preventive_action || '',
            status: this.normalizeStatus(item.status)
          });
        }
      }

      // The latest browser audit state takes precedence, while non-empty action text
      // already saved in PostgreSQL is retained when the browser copy is blank.
      for (const local of this.findings) {
        const db = merged.get(local.key);
        merged.set(local.key, {
          ...db,
          ...local,
          corrective_action: local.corrective_action || db?.corrective_action || '',
          preventive_action: local.preventive_action || db?.preventive_action || ''
        });
      }

      this.findings = Array.from(merged.values()).sort((a, b) => {
        const order: Record<CapaStatus, number> = { OPEN: 0, IN_PROGRESS: 1, RESOLVED: 2 };
        return order[this.normalizeStatus(a.status)] - order[this.normalizeStatus(b.status)] ||
          (a.hostname || '').localeCompare(b.hostname || '');
      });
      this.persistLocal();

      // Migrate local findings to PostgreSQL and keep both copies synchronized.
      if (this.findings.length > 0) await this.syncToBackend();
      this.message = this.findings.length ? '' : this.message;
    } catch (error) {
      this.backendConnected = false;
      console.warn('CAPA PostgreSQL sync unavailable; showing browser copy:', error);
      if (this.findings.length > 0) {
        this.message = 'Showing saved browser records. PostgreSQL is not responding; your existing findings are still visible.';
      } else if (auditKeys.length) {
        this.message = 'No failed checks were found in the saved audits. PostgreSQL could not be reached.';
      } else {
        this.message = 'No saved audit results were found. PostgreSQL could not be reached.';
      }
    }
  }

  private normalizeStatus(value: unknown): CapaStatus {
    const status = String(value || '').toUpperCase();
    if (status === 'IN_PROGRESS') return 'IN_PROGRESS';
    if (status === 'RESOLVED') return 'RESOLVED';
    return 'OPEN';
  }

  private async fetchCapaWithTimeout(): Promise<Finding[]> {
    const token = localStorage.getItem('token');
    if (!token) throw new Error('Login token is missing. Please log in again.');
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(`${this.apiUrl}/capa`, {
        method: 'GET',
        headers: { 'Authorization': `Bearer ${token}` },
        signal: controller.signal
      });
      if (!response.ok) throw new Error(`CAPA API returned HTTP ${response.status}`);
      const data = await response.json();
      return Array.isArray(data) ? data as Finding[] : [];
    } finally {
      window.clearTimeout(timeout);
    }
  }

  async saveCapa(finding: Finding): Promise<void> {
    if (!finding.corrective_action.trim()) {
      this.message = `Add the corrective action for ${finding.check_id} before saving.`;
      return;
    }
    if (!finding.preventive_action.trim()) {
      this.message = `Add the preventive action for ${finding.check_id} before saving.`;
      return;
    }
    if (finding.status === 'RESOLVED') {
      this.message = 'This finding was resolved by a passing re-audit and cannot be reopened from this page.';
      return;
    }

    this.persistLocal();
    try {
      await this.syncToBackend();
      this.backendConnected = true;
      this.message = `Corrective and preventive actions for ${finding.check_id} saved to PostgreSQL.`;
    } catch (error) {
      this.backendConnected = false;
      this.message = `Saved in this browser only. PostgreSQL sync failed: ${error instanceof Error ? error.message : 'Check the Flask server and login.'}`;
      console.error('CAPA save failed:', error);
    }
  }

  private async syncToBackend(): Promise<void> {
    const token = localStorage.getItem('token');
    if (!token) throw new Error('Login token is missing. Please log in again.');
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(`${this.apiUrl}/capa`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ findings: this.findings }),
        signal: controller.signal
      });
      if (!response.ok) throw new Error(`CAPA save API returned HTTP ${response.status}`);
    } finally {
      window.clearTimeout(timeout);
    }
  }

  private persistLocal(): void {
    localStorage.setItem('ismsFindingsCapa', JSON.stringify(this.findings));
  }

  getOpenCount(): number {
    return this.findings.filter(item => this.normalizeStatus(item.status) === 'OPEN').length;
  }

  getInProgressCount(): number {
    return this.findings.filter(item => this.normalizeStatus(item.status) === 'IN_PROGRESS').length;
  }

  getResolvedCount(): number {
    return this.findings.filter(item => this.normalizeStatus(item.status) === 'RESOLVED').length;
  }

  logout(): void {
    localStorage.removeItem('token');
    localStorage.removeItem('username');
    this.router.navigate(['/login']);
  }
}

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
    this.message = '';
    const storageKey = 'ismsFindingsCapa';
    let cached: Finding[] = [];

    try {
      const rawCached = localStorage.getItem(storageKey);
      cached = rawCached ? JSON.parse(rawCached) : [];
      if (!Array.isArray(cached)) cached = [];
    } catch (error) {
      console.error('Could not read cached CAPA records:', error);
      cached = [];
    }

    // Load PostgreSQL records first. The local cache is retained as a fallback
    // and also helps migrate CAPA entries created by the earlier prototype.
    let saved: Finding[] = cached;
    try {
      const token = localStorage.getItem('token');
      if (!token) throw new Error('Login token is missing. Please log in again.');
      const response = await fetch(`${this.apiUrl}/capa`, {
        method: 'GET',
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (!response.ok) {
        const details = await response.text();
        throw new Error(details || `Server returned ${response.status}`);
      }
      const databaseRows = await response.json() as Finding[];
      const merged = new Map<string, Finding>();
      for (const item of cached) merged.set(item.key, item);
      for (const item of (Array.isArray(databaseRows) ? databaseRows : [])) {
        const old = merged.get(item.key);
        merged.set(item.key, {
          ...old,
          ...item,
          corrective_action: item.corrective_action || old?.corrective_action || '',
          preventive_action: item.preventive_action || old?.preventive_action || '',
          last_checked: item.last_checked || old?.last_checked || new Date().toISOString()
        });
      }
      saved = Array.from(merged.values());
      this.backendConnected = true;
    } catch (error) {
      this.backendConnected = false;
      console.warn('CAPA database is not reachable; using local cache:', error);
    }

    const byKey = new Map<string, Finding>(
      saved.map(item => [item.key, {
        ...item,
        corrective_action: item.corrective_action || '',
        preventive_action: item.preventive_action || ''
      }] as [string, Finding])
    );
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
          // Windows checks from earlier prototype audits must not create Linux CAPA records.
          for (const [findingKey, finding] of byKey.entries()) {
            if (finding.asset_id === audit.asset_id) byKey.delete(findingKey);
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
              check_name: check.check_name,
              category: check.category || 'General',
              expected_value: check.expected_value || 'Not specified',
              observed_value: check.observed_value || 'Not collected',
              severity: check.severity || 'Not specified',
              evidence: check.evidence || 'The audit rule reported a failure.',
              audit_id: audit.audit_id,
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
                audit_id: audit.audit_id
              });
            }
          } else if (existing) {
            // Missing evidence is not proof that a previous finding is fixed.
            byKey.set(findingKey, {
              ...existing,
              last_audit_status: status || 'NOT ASSESSED',
              last_checked: now,
              audit_id: audit.audit_id
            });
          }
        }
      } catch (error) {
        console.warn(`Skipping unreadable audit record ${key}:`, error);
      }
    }

    this.findings = Array.from(byKey.values()).sort((a, b) => {
      const order: Record<CapaStatus, number> = { OPEN: 0, IN_PROGRESS: 1, RESOLVED: 2 };
      return order[a.status] - order[b.status] || a.hostname.localeCompare(b.hostname);
    });
    this.persistLocal();
    this.loading = false;

    if (this.backendConnected) {
      try {
        await this.syncToBackend();
      } catch (error) {
        this.backendConnected = false;
        this.message = 'PostgreSQL sync failed. Your current entries remain in this browser for now.';
        console.error('Could not sync CAPA records:', error);
      }
    }

    if (!this.message) {
      this.message = auditKeys.length || this.findings.length
        ? ''
        : 'No audit results have been generated yet. Run an endpoint audit first.';
    }
    if (!this.backendConnected && (auditKeys.length || this.findings.length)) {
      this.message = 'Backend not connected: CAPA changes are currently saved only in this browser. Start Flask and refresh to sync with PostgreSQL.';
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

    const response = await fetch(`${this.apiUrl}/capa`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
      },
      body: JSON.stringify({ findings: this.findings })
    });
    if (!response.ok) {
      const details = await response.text();
      throw new Error(details || `Server returned ${response.status}`);
    }
  }

  private persistLocal(): void {
    localStorage.setItem('ismsFindingsCapa', JSON.stringify(this.findings));
  }

  getOpenCount(): number {
    return this.findings.filter(item => item.status === 'OPEN').length;
  }

  getInProgressCount(): number {
    return this.findings.filter(item => item.status === 'IN_PROGRESS').length;
  }

  getResolvedCount(): number {
    return this.findings.filter(item => item.status === 'RESOLVED').length;
  }

  logout(): void {
    localStorage.removeItem('token');
    localStorage.removeItem('username');
    this.router.navigate(['/login']);
  }
}

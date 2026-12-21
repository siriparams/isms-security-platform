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

  constructor(private router: Router) {}

  ngOnInit(): void {
    this.loadFindings();
  }

  loadFindings(): void {
    this.loading = true;
    const storageKey = 'ismsFindingsCapa';
    let saved: Finding[] = [];

    try {
      const rawSaved = localStorage.getItem(storageKey);
      saved = rawSaved ? JSON.parse(rawSaved) : [];
      if (!Array.isArray(saved)) saved = [];
    } catch (error) {
      console.error('Could not read saved CAPA records:', error);
      saved = [];
    }

    const byKey = new Map<string, Finding>(
      saved.map(item => [item.key, item] as [string, Finding])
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
        const isLinuxNotAssessed = /linux|ubuntu|debian|fedora|centos|rhel|red hat|kali|opensuse|suse|alpine/.test(auditDescription);
        if (isLinuxNotAssessed) {
          // Remove findings generated earlier by incorrectly applying Windows rules to Linux.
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
    this.persist();
    this.loading = false;
    this.message = auditKeys.length
      ? ''
      : 'No audit results have been generated yet. Run an endpoint audit first.';
  }

  saveCapa(finding: Finding): void {
    if (!finding.corrective_action.trim()) {
      this.message = `Add the corrective action for ${finding.check_id} before saving.`;
      return;
    }
    if (finding.status === 'RESOLVED') {
      this.message = 'This finding was resolved by a passing re-audit and cannot be reopened from this page.';
      return;
    }
    this.persist();
    this.message = `CAPA updated for ${finding.check_id}.`;
  }

  private persist(): void {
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

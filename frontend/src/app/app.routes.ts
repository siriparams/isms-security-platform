import { Routes } from '@angular/router';

import { Login } from './login/login';
import { Home } from './home/home';
import { Inventory } from './inventory/inventory';
import { Audit } from './audit/audit';
import { Findings } from './findings/findings';
import { Reports } from './reports/reports';


export const routes: Routes = [

  // =====================================================
  // LOGIN
  // =====================================================

  {
    path: 'login',
    component: Login
  },


  // =====================================================
  // HOME
  // =====================================================

  {
    path: 'home',
    component: Home
  },


  // =====================================================
  // ASSET INVENTORY
  // =====================================================

  {
    path: 'inventory',
    component: Inventory
  },


  // =====================================================
  // AUDIT DETAILS
  // Example: /audit/3
  // =====================================================

  {
    path: 'audit/:id',
    component: Audit
  },


  // =====================================================
  // AUDIT MAIN PAGE
  // =====================================================

  {
    path: 'audit',
    component: Audit
  },


  // =====================================================
  // FINDINGS & CAPA
  // =====================================================

  {
    path: 'findings',
    component: Findings
  },


  // =====================================================
  // REPORTS & ANALYTICS
  // =====================================================

  {
    path: 'reports',
    component: Reports
  },


  // =====================================================
  // DEFAULT
  // =====================================================

  {
    path: '',
    redirectTo: 'login',
    pathMatch: 'full'
  },


  // =====================================================
  // UNKNOWN URL
  // =====================================================

  {
    path: '**',
    redirectTo: 'login'
  }

];
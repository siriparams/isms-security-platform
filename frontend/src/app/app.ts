import { Component, ViewEncapsulation } from '@angular/core';
import { RouterOutlet } from '@angular/router';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [RouterOutlet],
  templateUrl: './app.html',
  styleUrl: './app.css',
  // The root stylesheet contains shared light/dark overrides for all pages.
  encapsulation: ViewEncapsulation.None
})
export class App {
  isDarkTheme = false;

  constructor() {
    this.isDarkTheme = localStorage.getItem('isms-theme') === 'dark';
    this.applyTheme();
  }

  toggleTheme(): void {
    this.isDarkTheme = !this.isDarkTheme;
    this.applyTheme();
  }

  private applyTheme(): void {
    document.body.classList.toggle('isms-dark-theme', this.isDarkTheme);
    document.documentElement.style.colorScheme = this.isDarkTheme ? 'dark' : 'light';
    localStorage.setItem('isms-theme', this.isDarkTheme ? 'dark' : 'light');
  }
}

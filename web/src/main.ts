import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';
import { adoptSessionKey } from './lib/session';

// Before the app reads location.hash (its tab).
adoptSessionKey();

const target = document.getElementById('app');
if (target) mount(App, { target });

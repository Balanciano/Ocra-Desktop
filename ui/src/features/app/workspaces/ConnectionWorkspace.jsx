import React from 'react';
import { ConnectionView, ContactsView, HomeView, OnboardingView, VerificationView } from '../views/index.js';

export function ConnectionWorkspace({ kind, scope }) {
  if (kind === 'onboarding') return <OnboardingView scope={scope} />;
  if (kind === 'home') return <HomeView scope={scope} />;
  if (kind === 'contacts') return <ContactsView scope={scope} />;
  if (kind === 'verification') return <VerificationView scope={scope} />;
  return <ConnectionView scope={scope} />;
}

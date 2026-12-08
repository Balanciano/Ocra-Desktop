import React, { memo } from 'react';

const dayLabel = new Intl.DateTimeFormat(undefined, { dateStyle: 'long' });
const fullLabel = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'long' });
const shortLabel = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });

function messageDate(value) {
  if (value == null || value === '') return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

export const DayDivider = memo(function DayDivider({ value, previous }) {
  const date = messageDate(value);
  if (!date || date.toDateString() === messageDate(previous)?.toDateString()) return null;
  return <div className="message-day-divider">{dayLabel.format(date)}</div>;
});

export const MessageTime = memo(function MessageTime({ value }) {
  const date = messageDate(value);
  if (!date) return null;
  const full = fullLabel.format(date);
  return <time dateTime={date.toISOString()} title={full} aria-label={full}>{shortLabel.format(date)}</time>;
});

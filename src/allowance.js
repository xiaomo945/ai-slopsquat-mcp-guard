function formatAllowance(tier, count) {
  const term = { starter_pass: '30 days', team_pass_90d: '90 days' }[tier] || 'month';
  return Number.isSafeInteger(count) && count > 0 ? `${count.toLocaleString('en-US')} calls / ${term}` : 'see plan limits';
}
module.exports = { formatAllowance };

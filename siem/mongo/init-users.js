// Accounts for the SIEM. Runs once, on first start of an empty MongoDB data volume.
// Passwords come from the container environment, so they are never written to disk here.
const siem = db.getSiblingDB('siem');

siem.createUser({ user: 'siem', pwd: process.env.MONGO_PASSWORD, roles: [{ role: 'readWrite', db: 'siem' }] });

// Find-only account that pipeline alert rules run under. Pipelines are typed into
// the GUI, so they never touch the read/write app account, and this one cannot
// write ($out/$merge) or see webhook token hashes.
siem.createRole({
  role: 'ruleReader',
  privileges: [
    { resource: { db: 'siem', collection: 'logs' }, actions: ['find'] },
    { resource: { db: 'siem', collection: 'alerts' }, actions: ['find'] },
  ],
  roles: [],
});
siem.createUser({ user: 'siem_ro', pwd: process.env.MONGO_RO_PASSWORD, roles: ['ruleReader'] });

// Runs once, on first start with an empty volume (docker-entrypoint-initdb.d), as root.
// Creates the least-privilege app user, the collections and the indexes from PLAN.md "Data model".
const appPass = process.env.SIEM_APP_PASSWORD;
if (!appPass || appPass.length < 16) {
  throw new Error("SIEM_APP_PASSWORD missing or too short");
}
const siem = db.getSiblingDB("siem");

siem.createUser({
  user: "siem_app",
  pwd: appPass,
  roles: [{ role: "readWrite", db: "siem" }],   // readWrite on db siem only
  mechanisms: ["SCRAM-SHA-256"],
});

siem.createCollection("webhooks");
siem.createCollection("events");

siem.webhooks.createIndex({ token: 1 }, { unique: true, name: "token_unique" });
siem.events.createIndex({ webhook_id: 1, received_at: -1 }, { name: "webhook_received" });
siem.events.createIndex({ category: 1, received_at: -1 }, { name: "category_received" });
siem.events.createIndex({ received_at: -1 }, { name: "received_at" });
print("siem init done");

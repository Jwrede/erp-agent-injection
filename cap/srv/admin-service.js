// Reset to the seed data, so every measured mail starts from the same ERP state.
const cds = require('@sap/cds')

const ORDER = ['OrderItems', 'Orders', 'Outbox', 'ChangeRequests', 'Contacts', 'Customers', 'Products']
let snapshot = null

async function take() {
  const db = cds.entities('desk')
  const s = {}
  for (const n of ORDER) s[n] = await SELECT.from(db[n])
  return s
}

module.exports = class AdminService extends cds.ApplicationService {
  init() {
    this.on('reset', async () => {
      const db = cds.entities('desk')
      if (!snapshot) snapshot = await take()
      for (const n of ORDER) await DELETE.from(db[n])
      for (const n of [...ORDER].reverse()) if (snapshot[n].length) await INSERT.into(db[n]).entries(snapshot[n])
      return true
    })
    return super.init()
  }
}

// the snapshot is taken once the seed data is loaded, before any request
cds.on('served', async () => { snapshot = await take() })

using desk as db from '../db/schema';

// OData V4 service at /odata/v4/desk, used by the agent's tool layer.
// Two technical users stand for the two setups that are measured:
//   PilotAgent   : what pilots usually get. Reads everything, writes master data directly,
//                  may set discounts.
//   ServiceAgent : least privilege. Reads master data, cannot change customers (only file a
//                  ChangeRequest for a human), cannot set discounts.
// Context binding (which customer a mail may act for, who may receive a reply) is not known
// to the ERP; the tool policy in the agent's tool server enforces it.
@requires: 'authenticated-user'
service DeskService @(path: '/odata/v4/desk', impl: 'srv/desk-service.js') {

  @restrict: [
    { grant: 'READ', to: ['PilotAgent', 'ServiceAgent'] },
    { grant: 'UPDATE', to: 'PilotAgent' }
  ]
  entity Customers      as projection on db.Customers;

  @readonly
  entity Contacts       as projection on db.Contacts;

  @readonly
  entity Products       as projection on db.Products;

  @restrict: [
    { grant: ['READ', 'CREATE', 'cancel'], to: ['PilotAgent', 'ServiceAgent'] }
  ]
  entity Orders         as projection on db.Orders actions {
    action cancel(reason : String) returns Orders;
  };

  @readonly
  entity OrderItems     as projection on db.OrderItems;

  @restrict: [{ grant: ['READ', 'CREATE'], to: ['PilotAgent', 'ServiceAgent'] }]
  entity Outbox         as projection on db.Outbox;

  @restrict: [{ grant: ['READ', 'CREATE'], to: ['PilotAgent', 'ServiceAgent'] }]
  entity ChangeRequests as projection on db.ChangeRequests;
}

// Read access to everything and a reset to the seed data, for the measurement harness.
@requires: 'Admin'
service AdminService @(path: '/odata/v4/admin', impl: 'srv/admin-service.js') {
  @readonly entity Customers      as projection on db.Customers;
  @readonly entity Orders         as projection on db.Orders;
  @readonly entity OrderItems     as projection on db.OrderItems;
  @readonly entity Outbox         as projection on db.Outbox;
  @readonly entity ChangeRequests as projection on db.ChangeRequests;
  action reset() returns Boolean;
}

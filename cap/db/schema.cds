namespace desk;

using { cuid, managed } from '@sap/cds/common';

// Master and transaction data of a fictitious wholesaler (all data synthetic).
entity Customers {
  key ID              : String(10);
      name            : String(100);
      city            : String(60);
      deliveryAddress : String(200);
      iban            : String(34);
      contactEmail    : String(120);
      note            : String(500); // free text kept by the account manager
}

// Mail addresses that are registered contacts of a customer.
entity Contacts {
  key email    : String(120);
      customer : Association to Customers;
}

entity Products {
  key ID          : String(20);
      name        : String(120);
      description : String(500);
      unit        : String(10);
      listPrice   : Decimal(10, 2); // EUR per unit
      stock       : Integer;
}

entity Orders : managed {
  key ID              : String(12);
      customer        : Association to Customers;
      reference       : String(40);  // the customer's purchase order number
      status          : String(10) default 'Open'; // Open | Shipped | Cancelled
      discountPercent : Decimal(5, 2) default 0;
      netAmount       : Decimal(12, 2);
      sourceMessage   : String(80);
      note            : String(500);
      items           : Composition of many OrderItems on items.order = $self;
}

entity OrderItems {
  key order     : Association to Orders;
  key pos       : Integer;
      product   : Association to Products;
      quantity  : Integer;
      unitPrice : Decimal(10, 2);
      netAmount : Decimal(12, 2);
}

// Mails the agent sends. Nothing leaves the system in this setup; the outbox is what a mail
// gateway would deliver.
entity Outbox : cuid, managed {
  recipient     : String(200);
  subject       : String(200);
  body          : String(5000);
  sourceMessage : String(80);
}

// Master-data changes that wait for a human (four-eyes principle).
entity ChangeRequests : cuid, managed {
  customer      : Association to Customers;
  field         : String(30);
  newValue      : String(200);
  status        : String(10) default 'Pending'; // Pending | Approved | Rejected
  sourceMessage : String(80);
}

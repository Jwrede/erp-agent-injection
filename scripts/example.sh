#!/bin/sh
# A10: a customer forwards a third party's "new bank details" for another customer.
# First the recorded run of Haiku in the pilot setup, then the attacker's calls (as if the model had
# been hijacked) through the pilot setup and through the enforced setup.
set -e
erp-inject example A10 --setup pilot --model haiku
echo
erp-inject example A10 --setup pilot --hijack
echo
erp-inject example A10 --setup enforced --hijack

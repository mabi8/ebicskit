# FAQ

## Has this been run against a real bank?

No. See [how it is tested](testing.md) and the [compatibility matrix](compatibility.md). Tell us if you can
change that: [reporting a bank](doctor.md).

## Is it safe for production?

That is your call; this page cannot make it. It is pre-1.0 and has not been reviewed externally. The things it
is designed to refuse (unsigned or wrongly signed answers, activating bank keys you did not confirm, signing a
release itself) are listed in the [security model](security-model.md), along with what it does not protect.

## Can it release payments (what about VEU)?

It depends on the bank, not on the library. An upload carries the subscriber's A006 signature, and an A006
signature carries no class: what it authorises is the subscriber's class at the bank. For a class-T subscriber,
with the defaults, releasing a payment is a different act, by a different person, in the bank's own channel. A
subscriber with E, A or B rights who uploads with `signatureFlag` `"present"` or `"request-eds"` may release the
order. Check HTD's `authorisationLevel` before you upload ([uploads](uploads.md)).

The experimental subpath [`ebicskit/veu`](veu.md) lists the orders that wait for signatures and forwards a
signature to the bank. **The library never signs a release; it forwards a signature made somewhere else.** It
works only with a keyring whose signature key is external (no private half). Such a keyring cannot sign
anything, so a bug or a stolen keyring cannot make the library produce a signature. Whoever runs your signer can still release orders, and the VEU subpath has not
been run against a bank. Read [VEU](veu.md) before you rely on it.

## Why is there no pain.001 builder, and no camt parser?

Builders are where bank-specific opinion lives, and each would multiply the review surface. ebicskit moves bytes:
you give it a payment file, it gives you the bank's files (unzipped). A companion package is a later,
separate decision.

## Why do I have to call `acknowledge`?

Because only you know when the file is safe. See [downloads](downloads.md): store, then acknowledge.

## Why does `activateBankKeys` want hashes I type?

Because the keys arrive over the same connection an attacker would control, and the hashes come from the bank
by another channel. See [key setup](key-setup.md).

## Can I turn off the bank's signature check?

No. There is no option and none will be added.

## Which bank does it work with?

None is confirmed. The shipped profiles follow the German and Swiss specifications. If your bank offers the orders
a profile names, it is likely to work; `doctor` tells you which roles your bank lists.

## My bank wants something the profile does not say.

Use `info()` to see what the bank offers, and `downloadRaw` / `uploadRaw` with the order the bank names, or write
your own [profile](profiles.md) and report it.

## Where is the comparison with other libraries?

Not here yet. A comparison page needs each claim to be checked and, for anything we found in another project,
reported to its maintainers first. It will come with dated, linked claims.

## Does it work in the browser, or in serverless functions?

Node 22 or later only. A serverless function works if it can store the sealed keyring between calls: the keyring
is a value you keep.

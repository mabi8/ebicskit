/**
 * Package L acceptance (plan § 12.1, row "L key-management orders"), admin half: the generic
 * admin-order table (HAA, HTD, HKD, HPD, HAC).
 *
 * - the table is exactly the five public admin orders, all downloads, no VEU order;
 * - HAA / HTD / HKD / HPD order data the mock bank generates (its own XML code) parses, for H005
 *   and H004;
 * - hand-written order data in the shape of the XSDs (accounts with IBAN + national numbers,
 *   permissions with accounts and amount limits, `NumSigRequired`, support flags) parses to the
 *   documented values;
 * - anything else is `order_data_invalid`: not XML, wrong root, wrong protocol, broken required
 *   fields, bad booleans.
 *
 * Synthetic only: made-up IDs and account numbers that are not IBAN-shaped.
 */
import { describe, expect, test } from "vitest";
import { VerificationError } from "../errors.js";
import { NS, type AdminOrderType } from "../internal/contracts.js";
import { realXml } from "../internal/wire.js";
import type { ProtocolVersion } from "../types.js";
import { createMockBank } from "../../test/mock-bank/index.js";
import { decrypt, downloadInit, post, read, vectorBankKeys, vectorParty, type Bank } from "../../test/mock-bank/test-client.js";
import { createAdminOrders } from "./admin.js";

const admin = createAdminOrders({ xml: realXml() });
const enc = (s: string): Uint8Array => Buffer.from(s, "utf8");

async function expectInvalid(fn: () => unknown, label: string): Promise<void> {
  let e: unknown;
  try {
    await fn();
  } catch (err) {
    e = err;
  }
  expect(e, label).toBeInstanceOf(VerificationError);
  expect((e as VerificationError).code, label).toBe("order_data_invalid");
  expect((e as VerificationError).sent, label).toBe(true);
}

describe("the table", () => {
  test("exactly HAA HTD HKD HPD HAC, all downloads", () => {
    expect(admin.entries.map((e) => e.type)).toEqual(["HAA", "HTD", "HKD", "HPD", "HAC"]);
    for (const e of admin.entries) {
      expect(e.direction).toBe("download");
      expect(admin.get(e.type)).toBe(e);
    }
    expect(Object.isFrozen(admin.entries)).toBe(true);
  });

  test("an order outside the table is a bug, not a lookup miss", () => {
    for (const t of ["HVU", "HVE", "HVS", "INI", "BTU"]) expect(() => admin.get(t as AdminOrderType)).toThrow(/not an admin order/);
  });

  test("HAC is returned raw: parse is null whatever the bytes", () => {
    expect(admin.get("HAC").parse("H005", enc("<Document/>"))).toBeNull();
    expect(admin.get("HAC").parse("H004", new Uint8Array([0, 1, 2]))).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------
// Against the mock bank
// ---------------------------------------------------------------------------------------------

describe("order data from the mock bank", async () => {
  const party = await vectorParty();
  const vb = await vectorBankKeys();
  const BANK: Bank = { auth: vb.auth, enc: vb.enc, authCert: vb.authCert, encCert: vb.encCert };
  const bank = await createMockBank({
    format: "ebicskit-mock-bank/1",
    name: "l-admin",
    description: "package L: admin orders",
    protocols: ["H005", "H004"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [
      {
        partnerId: "PARTNER1",
        userId: "USER0001",
        state: "ready",
        keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
        permissions: [
          { order: { btf: { service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" } }, level: "T" },
          { order: { btf: { service: "SCT", msgName: "pain.001" } }, level: "E" },
          { order: { orderType: "C53" }, level: "T" },
          { order: { orderType: "CCT" }, level: "A" },
          ...(["HTD", "HKD", "HAA", "HPD"] as const).map((a) => ({ order: { admin: a }, level: "T" as const })),
        ],
      },
    ],
    downloads: [
      { order: { btf: { service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" } }, files: [{ payload: { text: "x" } }] },
      { order: { orderType: "C53" }, files: [{ payload: { text: "y" } }] },
    ],
    uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }, { order: { orderType: "CCT" } }],
    faults: [],
  });

  async function fetch(protocol: ProtocolVersion, type: "HAA" | "HTD" | "HKD" | "HPD"): Promise<Buffer> {
    const order = protocol === "H005" ? { admin: type } : { orderType: type };
    const r = read(await bank.transport.post(post(downloadInit(protocol, party, BANK, order))), vb.auth);
    expect(r.technical).toBe("000000");
    return decrypt(party, r.encryptedKey ?? "", r.orderData ?? "");
  }

  test("H005 HTD: partner, BTFs with direction, this subscriber's levels", async () => {
    const htd = admin.get("HTD").parse("H005", await fetch("H005", "HTD"));
    expect(htd.partnerName).toBe("Mock customer");
    expect(htd.accounts).toEqual([]);
    const eop = htd.orders.find((o) => o.spec.kind === "btf" && o.spec.service === "EOP");
    expect(eop).toEqual({
      spec: { kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" },
      direction: "download",
      authorisationLevel: "T",
    });
    const sct = htd.orders.find((o) => o.spec.kind === "btf" && o.spec.service === "SCT");
    expect(sct).toEqual({ spec: { kind: "btf", service: "SCT", msgName: "pain.001" }, direction: "upload", authorisationLevel: "E" });
    // Admin permissions appear as admin specs.
    expect(htd.orders.filter((o) => o.spec.kind === "admin").map((o) => (o.spec.kind === "admin" ? o.spec.type : "")).sort()).toEqual(["HAA", "HKD", "HPD", "HTD"]);
  });

  test("H004 HTD: order types with transfer direction and levels", async () => {
    const htd = admin.get("HTD").parse("H004", await fetch("H004", "HTD"));
    expect(htd.orders.find((o) => o.spec.kind === "orderType" && o.spec.orderType === "C53")).toEqual({
      spec: { kind: "orderType", orderType: "C53" },
      direction: "download",
      authorisationLevel: "T",
    });
    expect(htd.orders.find((o) => o.spec.kind === "orderType" && o.spec.orderType === "CCT")).toEqual({
      spec: { kind: "orderType", orderType: "CCT" },
      direction: "upload",
      authorisationLevel: "A",
    });
    expect(htd.orders.some((o) => o.spec.kind === "admin" && o.spec.type === "HTD")).toBe(true);
  });

  test("HKD with one user carries that user's levels", async () => {
    for (const protocol of ["H005", "H004"] as const) {
      const hkd = admin.get("HKD").parse(protocol, await fetch(protocol, "HKD"));
      expect(hkd.orders.length).toBeGreaterThan(0);
      expect(hkd.orders.every((o) => o.authorisationLevel !== undefined)).toBe(true);
    }
  });

  test("HAA lists what is waiting", async () => {
    expect(admin.get("HAA").parse("H005", await fetch("H005", "HAA")).orders).toEqual([
      { kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" },
    ]);
    expect(admin.get("HAA").parse("H004", await fetch("H004", "HAA")).orders).toEqual([{ kind: "orderType", orderType: "C53" }]);
  });

  test("HPD lists the protocols", async () => {
    for (const protocol of ["H005", "H004"] as const) {
      expect(admin.get("HPD").parse(protocol, await fetch(protocol, "HPD"))).toEqual({ protocolVersions: ["H005", "H004"] });
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Hand-written order data in the shape of the XSDs
// ---------------------------------------------------------------------------------------------

const H5 = NS.H005;
const H4 = NS.H004;

const accountsXml = `
  <AccountInfo ID="ACC1" Currency="CHF" Description="Main account">
    <AccountNumber>12345678</AccountNumber>
    <AccountNumber international="true">ACCT-INTL-0001</AccountNumber>
    <NationalBankCode format="other">1000</NationalBankCode>
    <BankCode international="true">TESTXXAAXXX</BankCode>
    <AccountHolder>Example Holder Ltd</AccountHolder>
  </AccountInfo>
  <AccountInfo ID="ACC2">
    <NationalAccountNumber format="other">987654</NationalAccountNumber>
    <NationalBankCode format="other">2000</NationalBankCode>
  </AccountInfo>`;

const htd5 = `<HTDResponseOrderData xmlns="${H5}">
  <PartnerInfo>
    <AddressInfo><Name> Example Partner </Name></AddressInfo>
    <BankInfo><HostID>HOSTID01</HostID></BankInfo>
    ${accountsXml}
    <OrderInfo>
      <AdminOrderType>BTU</AdminOrderType>
      <Service><ServiceName>SCT</ServiceName><ServiceOption>VOI</ServiceOption><MsgName version="09" variant="001" format="XML">pain.001</MsgName></Service>
      <Description>SEPA credit transfer</Description>
      <NumSigRequired>2</NumSigRequired>
    </OrderInfo>
    <OrderInfo>
      <AdminOrderType>BTD</AdminOrderType>
      <Service><ServiceName>EOP</ServiceName><Scope>DE</Scope><Container containerType="ZIP"/><MsgName version="08">camt.053</MsgName></Service>
      <Description>Statements</Description>
    </OrderInfo>
    <OrderInfo>
      <AdminOrderType>HVU</AdminOrderType>
      <Description>VEU overview</Description>
    </OrderInfo>
  </PartnerInfo>
  <UserInfo>
    <UserID Status="1">USER0001</UserID>
    <Name>Example User</Name>
    <Permission AuthorisationLevel="T">
      <AdminOrderType>BTU</AdminOrderType>
      <Service><ServiceName>SCT</ServiceName><ServiceOption>VOI</ServiceOption><MsgName version="09" variant="001" format="XML">pain.001</MsgName></Service>
      <AccountID>ACC1</AccountID>
      <MaxAmount Currency="CHF">1000.00</MaxAmount>
    </Permission>
    <Permission AuthorisationLevel="E">
      <AdminOrderType>BTU</AdminOrderType>
      <Service><ServiceName>SCT</ServiceName><ServiceOption>VOI</ServiceOption><MsgName version="09" variant="001" format="XML">pain.001</MsgName></Service>
      <AccountID>ACC2</AccountID>
      <MaxAmount>50.5</MaxAmount>
    </Permission>
    <Permission AuthorisationLevel="T">
      <AdminOrderType>BTD</AdminOrderType>
    </Permission>
    <Permission AuthorisationLevel="T">
      <AdminOrderType>HAC</AdminOrderType>
    </Permission>
  </UserInfo>
</HTDResponseOrderData>`;

describe("hand-written order data", () => {
  test("H005 HTD: accounts, permissions joined to orders, the strongest level wins", () => {
    const htd = admin.get("HTD").parse("H005", enc(htd5));
    expect(htd.partnerName).toBe("Example Partner");
    expect(htd.accounts).toEqual([
      { id: "ACC1", currency: "CHF", accountNumber: "ACCT-INTL-0001", bankCode: "TESTXXAAXXX", holder: "Example Holder Ltd", description: "Main account" },
      { id: "ACC2", currency: "EUR", accountNumber: "987654", bankCode: "2000" },
    ]);
    expect(htd.orders).toEqual([
      {
        spec: { kind: "btf", service: "SCT", option: "VOI", msgName: "pain.001", msgVersion: "09", msgVariant: "001", msgFormat: "XML" },
        direction: "upload",
        // One permission says T, another E: E is reported, so a caller looking for "T only" is not misled.
        authorisationLevel: "E",
        requiredSignatures: 2,
        accountIds: ["ACC1", "ACC2"],
        // The two permissions carry different limits: no single limit is reported.
      },
      {
        spec: { kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" },
        direction: "download",
        // A permission without Service covers every order of its AdminOrderType.
        authorisationLevel: "T",
      },
      { spec: { kind: "admin", type: "HAC" }, direction: "download", authorisationLevel: "T" },
    ]);
  });

  test("H004 HTD / HKD: order types, account restriction, amount; HKD with two users has no per-subscriber level", () => {
    const partner = `<PartnerInfo>
      <AddressInfo><Name>P</Name></AddressInfo><BankInfo><HostID>HOSTID01</HostID></BankInfo>
      ${accountsXml}
      <OrderInfo><OrderType>CCT</OrderType><TransferType>Upload</TransferType><Description>SEPA</Description><NumSigRequired>1</NumSigRequired></OrderInfo>
      <OrderInfo><OrderType>C53</OrderType><TransferType>Download</TransferType><Description>camt.053</Description></OrderInfo>
      <OrderInfo><OrderType>HTD</OrderType><TransferType>Download</TransferType><Description>HTD</Description></OrderInfo>
    </PartnerInfo>`;
    const user = (id: string, level: string) =>
      `<UserInfo><UserID Status="1">${id}</UserID><Permission AuthorisationLevel="${level}"><OrderTypes>CCT C53</OrderTypes><AccountID>ACC1</AccountID><MaxAmount>99</MaxAmount></Permission></UserInfo>`;
    const htd = admin.get("HTD").parse("H004", enc(`<HTDResponseOrderData xmlns="${H4}">${partner}${user("USER0001", "B")}</HTDResponseOrderData>`));
    expect(htd.orders).toEqual([
      { spec: { kind: "orderType", orderType: "CCT" }, direction: "upload", authorisationLevel: "B", requiredSignatures: 1, accountIds: ["ACC1"], maxAmount: { amount: "99", currency: "EUR" } },
      { spec: { kind: "orderType", orderType: "C53" }, direction: "download", authorisationLevel: "B", accountIds: ["ACC1"], maxAmount: { amount: "99", currency: "EUR" } },
      { spec: { kind: "admin", type: "HTD" }, direction: "download" },
    ]);
    const hkd = admin.get("HKD").parse("H004", enc(`<HKDResponseOrderData xmlns="${H4}">${partner}${user("USER0001", "T")}${user("USER0002", "E")}</HKDResponseOrderData>`));
    expect(hkd.orders.map((o) => o.authorisationLevel)).toEqual([undefined, undefined, undefined]);
    expect(hkd.accounts.length).toBe(2);
  });

  test("HAA in both protocols; an empty H005 HAA is no orders", () => {
    expect(
      admin.get("HAA").parse(
        "H005",
        enc(`<HAAResponseOrderData xmlns="${H5}"><Service><ServiceName>STM</ServiceName><MsgName>mt940</MsgName></Service><Service><ServiceName>EOP</ServiceName><Scope>CH</Scope><MsgName>camt.053</MsgName></Service></HAAResponseOrderData>`),
      ).orders,
    ).toEqual([
      { kind: "btf", service: "STM", msgName: "mt940" },
      { kind: "btf", service: "EOP", scope: "CH", msgName: "camt.053" },
    ]);
    expect(admin.get("HAA").parse("H005", enc(`<HAAResponseOrderData xmlns="${H5}"/>`)).orders).toEqual([]);
    expect(admin.get("HAA").parse("H004", enc(`<HAAResponseOrderData xmlns="${H4}"><OrderTypes> C53  HAC
      STA </OrderTypes></HAAResponseOrderData>`)).orders).toEqual([
      { kind: "orderType", orderType: "C53" },
      { kind: "admin", type: "HAC" },
      { kind: "orderType", orderType: "STA" },
    ]);
  });

  test("HPD: versions and support flags (absent attribute = supported, absent element = unknown)", () => {
    const hpd = (ns: string, params: string) =>
      enc(
        `<HPDResponseOrderData xmlns="${ns}"><AccessParams><URL>https://bank.invalid/ebics</URL><Institute>Bank</Institute></AccessParams>` +
          `<ProtocolParams><Version><Protocol>H004 H005</Protocol><Authentication>X002</Authentication><Encryption>E002</Encryption><Signature>A006</Signature></Version>${params}</ProtocolParams></HPDResponseOrderData>`,
      );
    expect(admin.get("HPD").parse("H005", hpd(H5, `<Recovery/><PreValidation supported="false"/><ClientDataDownload supported="1"/><DownloadableOrderData supported="0"/>`))).toEqual({
      protocolVersions: ["H004", "H005"],
      recovery: true,
      prevalidation: false,
      clientDataDownload: true,
      downloadableOrderData: false,
    });
    expect(admin.get("HPD").parse("H004", hpd(H4, `<Recovery supported="true"/><X509Data supported="true" persistent="false"/>`))).toEqual({
      protocolVersions: ["H004", "H005"],
      recovery: true,
      x509Data: true,
    });
  });

  test("results are frozen", () => {
    const htd = admin.get("HTD").parse("H005", enc(htd5));
    expect(Object.isFrozen(htd)).toBe(true);
    expect(Object.isFrozen(htd.orders)).toBe(true);
    expect(Object.isFrozen(htd.orders[0])).toBe(true);
  });

  test("malformed order data is order_data_invalid", async () => {
    const bad: [string, "HAA" | "HTD" | "HKD" | "HPD", ProtocolVersion, string][] = [
      ["not XML", "HTD", "H005", "<html><body>oops"],
      ["DOCTYPE", "HTD", "H005", `<!DOCTYPE x [<!ENTITY a "b">]><HTDResponseOrderData xmlns="${H5}"/>`],
      ["wrong root", "HTD", "H005", `<HKDResponseOrderData xmlns="${H5}"/>`],
      ["H004 data read as H005", "HTD", "H005", htd5.replace(H5, H4)],
      ["no PartnerInfo", "HTD", "H005", `<HTDResponseOrderData xmlns="${H5}"><UserInfo><UserID Status="1">U</UserID></UserInfo></HTDResponseOrderData>`],
      ["Service without MsgName", "HAA", "H005", `<HAAResponseOrderData xmlns="${H5}"><Service><ServiceName>STM</ServiceName></Service></HAAResponseOrderData>`],
      ["Service without ServiceName", "HAA", "H005", `<HAAResponseOrderData xmlns="${H5}"><Service><MsgName>mt940</MsgName></Service></HAAResponseOrderData>`],
      ["unknown container", "HAA", "H005", `<HAAResponseOrderData xmlns="${H5}"><Service><ServiceName>STM</ServiceName><Container containerType="TAR"/><MsgName>x</MsgName></Service></HAAResponseOrderData>`],
      ["H004 HAA without OrderTypes", "HAA", "H004", `<HAAResponseOrderData xmlns="${H4}"/>`],
      ["account without ID", "HTD", "H005", htd5.replace('ID="ACC2"', "")],
      ["NumSigRequired not a number", "HTD", "H005", htd5.replace("<NumSigRequired>2<", "<NumSigRequired>two<")],
      ["H004 OrderInfo without TransferType", "HTD", "H004", `<HTDResponseOrderData xmlns="${H4}"><PartnerInfo><AddressInfo/><BankInfo><HostID>H</HostID></BankInfo><OrderInfo><OrderType>C53</OrderType><Description>x</Description></OrderInfo></PartnerInfo><UserInfo><UserID Status="1">U</UserID></UserInfo></HTDResponseOrderData>`],
      ["HPD without Version/Protocol", "HPD", "H005", `<HPDResponseOrderData xmlns="${H5}"><AccessParams/><ProtocolParams/></HPDResponseOrderData>`],
      ["HPD bad boolean", "HPD", "H005", `<HPDResponseOrderData xmlns="${H5}"><AccessParams/><ProtocolParams><Version><Protocol>H005</Protocol></Version><Recovery supported="yes"/></ProtocolParams></HPDResponseOrderData>`],
    ];
    for (const [label, type, protocol, xmlText] of bad) {
      await expectInvalid(() => admin.get(type).parse(protocol, enc(xmlText)), label);
    }
  });
});

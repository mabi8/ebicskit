/**
 * The mock bank's own C14N must equal the oracle's (ebics-client-php, via the committed golden
 * vectors) byte for byte — otherwise the bank would verify or sign something else than a bank does.
 */
import { describe, expect, test } from "vitest";
import { loadVectors } from "../oracle/vectors.js";
import { c14nAuthenticated, c14nDocument, parse, XmlError } from "./xml.js";

const file = await loadVectors("c14n", "ebics-fragments");

describe("mock-bank xml: C14N equals the oracle", () => {
  test.each(file.cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const doc = parse(c.input.xml);
    const got = c.input.mode === "authenticate" ? c14nAuthenticated(doc) : c14nDocument(doc);
    expect(Buffer.from(got).toString("base64")).toBe(c.output.canonical);
  });
});

describe("mock-bank xml: refuses what is not well-formed", () => {
  test.each([
    ["mismatched tags", "<a></b>"],
    ["unclosed", "<a><b></b>"],
    ["undeclared prefix", "<p:a/>"],
    ["a DTD", '<!DOCTYPE a [<!ENTITY x "y">]><a/>'],
    ["unknown entity", "<a>&x;</a>"],
    ["two roots", "<a/><b/>"],
    ["empty", ""],
    ["an HTML page", "<html><body><p>Service unavailable<br></p></body></html>"],
  ])("%s", (_n, xml) => {
    expect(() => parse(xml)).toThrow(XmlError);
  });
});

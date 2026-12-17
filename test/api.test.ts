import { guardianValidation, User } from "../src/api";

const baseUser: User = {
  firstName: "Test",
  lastName: "User",
  email: "test.user@guardian.co.uk",
  authenticatingSystem: "test",
  authenticatedIn: ["test"],
  expires: Date.now() + 60 * 60 * 1000,
  multifactor: true,
};

describe("guardianValidation", () => {
  test("accepts a Guardian user with multifactor", () => {
    expect(guardianValidation(baseUser)).toBe(true);
  });

  test("rejects a Guardian user without multifactor", () => {
    expect(guardianValidation({ ...baseUser, multifactor: false })).toBe(false);
  });

  test.each([
    "test.user@example.com",
    "test.user@notguardian.co.uk",
    "test.user@guardian.co.uk.example.com",
    "test.user@theguardian.com",
  ])("rejects a multifactor user with non-Guardian email %s", (email) => {
    expect(guardianValidation({ ...baseUser, email })).toBe(false);
  });
});

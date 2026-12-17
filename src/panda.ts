import * as cookie from "cookie";
import * as crypto from "node:crypto";

import { S3 } from "@aws-sdk/client-s3";
import { fromNodeProviderChain } from "@aws-sdk/credential-providers";
import { AwsCredentialIdentityProvider } from "@aws-sdk/types";
import {
  AuthenticationResult,
  gracePeriodInMillis,
  User,
  ValidateUserFn,
} from "./api";
import { fetchPublicKey, PublicKeyHolder } from "./fetch-public-key";
import { getErrorMessage } from "./getErrorMessage";
import {
  calculateKeyObjectHashId,
  logKeyDiffs,
  parseCookieParams,
  parseUser,
  sign,
} from "./utils";
import { CookiePayload } from "./cookiePayload";

export function createCookie(user: User, privateKey: string): string {
  let queryParams: string[] = [];

  queryParams.push("firstName=" + user.firstName);
  queryParams.push("lastName=" + user.lastName);
  queryParams.push("email=" + user.email);
  user.avatarUrl && queryParams.push("avatarUrl=" + user.avatarUrl);
  queryParams.push("system=" + user.authenticatingSystem);
  queryParams.push("authedIn=" + user.authenticatedIn.join(","));
  queryParams.push("expires=" + user.expires.toString());
  queryParams.push("multifactor=" + String(user.multifactor));
  if (queryParams.some((param) => param.indexOf("&") !== -1)) {
    throw new Error("Cookie values must not contain '&'");
  }
  const combined = queryParams.join("&");

  const queryParamsString = Buffer.from(combined).toString("base64");

  const signature = sign(combined, privateKey);

  return queryParamsString + "." + signature;
}

export function validateVerifiedPayload(
  pandaCookieData: string,
  currentTime: Date,
  validateUser: ValidateUserFn,
): AuthenticationResult {
  const currentTimestampInMillis = currentTime.getTime();

  if (parseCookieParams(pandaCookieData) === undefined) {
    return {
      success: false,
      reason: "invalid-cookie",
    };
  }

  try {
    const user: User = parseUser(pandaCookieData);
    const isExpired = user.expires < currentTimestampInMillis;

    if (!validateUser(user)) {
      return {
        success: false,
        reason: "invalid-user",
        user,
      };
    }

    if (isExpired) {
      const gracePeriodEndsAtEpochTimeMillis =
        user.expires + gracePeriodInMillis;
      if (gracePeriodEndsAtEpochTimeMillis < currentTimestampInMillis) {
        return {
          success: false,
          reason: "expired-cookie",
        };
      } else {
        return {
          success: true,
          shouldRefreshCredentials: true,
          mustRefreshByEpochTimeMillis: gracePeriodEndsAtEpochTimeMillis,
          user,
        };
      }
    }

    return {
      success: true,
      shouldRefreshCredentials: false,
      user,
    };
  } catch (error) {
    console.error(error);
    return {
      success: false,
      reason: "unknown",
    };
  }
}

export type BuilderParams = {
  cookieName: string;
  region: string;
  bucket: string;
  keyFile: string;
  validateUser: ValidateUserFn;
  credentialsProvider?: AwsCredentialIdentityProvider;
};

export class PanDomainAuthentication {
  cookieName: string;
  bucket: string;
  keyFile: string;
  validateUser: ValidateUserFn;

  publicKey: PublicKeyHolder;
  keyCacheTimeInMillis: number = 60 * 1000; // 1 minute
  keyUpdateTimer?: NodeJS.Timeout;
  s3Client: S3;

  static readonly initialRetryBackoffMillis = 1000;
  static readonly maxRetryBackoffMillis = 30 * 1000;
  private refreshInFlight?: Promise<crypto.KeyObject[]>;
  private nextRetryAt = 0;
  private retryBackoffMillis = PanDomainAuthentication.initialRetryBackoffMillis;

  static async builder({
    cookieName,
    region,
    bucket,
    keyFile,
    validateUser,
    credentialsProvider = fromNodeProviderChain(),
  }: BuilderParams): Promise<PanDomainAuthentication> {
    const s3Client = new S3({
      region,
      credentials: credentialsProvider,
      // Bound how long a (shared) key refresh can hang for.
      requestHandler: { connectionTimeout: 5000, requestTimeout: 10000 },
    });
    const publicKey = await fetchPublicKey({
      s3: s3Client,
      bucket,
      keyFile,
    });

    return new PanDomainAuthentication(
      cookieName,
      bucket,
      s3Client,
      keyFile,
      validateUser,
      publicKey,
    );
  }

  constructor(
    cookieName: string,
    bucket: string,
    s3Client: S3,
    keyFile: string,
    validateUser: ValidateUserFn,
    publicKey: PublicKeyHolder,
  ) {
    this.cookieName = cookieName;
    this.bucket = bucket;
    this.keyFile = keyFile;
    this.publicKey = publicKey;
    this.validateUser = validateUser;
    this.s3Client = s3Client;

    this.keyUpdateTimer = setInterval(
      () => this.getPublicKeys(),
      /**
       * If the cache is stale after N seconds, and the check-fetch-and-set cycle takes R seconds to complete, then we need to wait N + R seconds between checks.
       * If we triggered the cycle every N seconds, it would always see a value that has R seconds left before it's stale.
       * The round-trip to S3 shouldn't take longer than 1s, so let's add 1s to the cache time.
       * */
      this.keyCacheTimeInMillis + 1000,
    );
  }

  stop(): void {
    if (this.keyUpdateTimer) {
      clearInterval(this.keyUpdateTimer);
      this.keyUpdateTimer = undefined;
      console.log("Stopped key update timer for PanDomainAuthentication");
    }
  }

  async getPublicKeys(): Promise<crypto.KeyObject[]> {
    const publicKeyHolder = this.publicKey;
    const now = Date.now();
    const isStale =
      now - publicKeyHolder.lastUpdated.getTime() > this.keyCacheTimeInMillis;

    // Within the failure backoff window, keep serving the cached keys rather than hitting S3 again.
    if (!isStale || now < this.nextRetryAt) {
      return publicKeyHolder.keys;
    }

    // Share a single in-flight fetch between all concurrent callers.
    if (!this.refreshInFlight) {
      this.refreshInFlight = this.refreshPublicKeys(publicKeyHolder).finally(
        () => {
          this.refreshInFlight = undefined;
        },
      );
    }
    return this.refreshInFlight;
  }

  private async refreshPublicKeys(
    publicKeyHolder: PublicKeyHolder,
  ): Promise<crypto.KeyObject[]> {
    try {
      const newKeyHolder = await fetchPublicKey({
        s3: this.s3Client,
        bucket: this.bucket,
        keyFile: this.keyFile,
      });
      const { keys } = newKeyHolder;
      this.publicKey = newKeyHolder;
      this.retryBackoffMillis = PanDomainAuthentication.initialRetryBackoffMillis;
      this.nextRetryAt = 0;

      logKeyDiffs(publicKeyHolder.keys, keys);

      return keys;
    } catch (error) {
      this.nextRetryAt = Date.now() + this.retryBackoffMillis;
      console.error(
        `Error fetching public key from S3, falling back to cached key (next retry in ${
          this.retryBackoffMillis
        }ms). Error: ${getErrorMessage(error)}`,
      );
      this.retryBackoffMillis = Math.min(
        this.retryBackoffMillis * 2,
        PanDomainAuthentication.maxRetryBackoffMillis,
      );
      return publicKeyHolder.keys;
    }
  }

  async decode<T>(
    f: (publicKey: crypto.KeyObject) => T | undefined | Promise<T | undefined>,
  ): Promise<T | undefined> {
    const publicKeys = await this.getPublicKeys();
    for (const key of publicKeys) {
      try {
        const result = await f(key);
        if (result !== undefined) {
          console.log(
            `Successfully decoded with one of the public keys. Key hash: ${calculateKeyObjectHashId(
              key,
            )}`,
          );
          return result;
        }
      } catch (error) {
        console.error(
          `Error decoding with public key ${calculateKeyObjectHashId(
            key,
          )}: ${getErrorMessage(error)}`,
        );
      }
    }
    return undefined;
  }

  async verify(
    requestCookies: string | undefined,
  ): Promise<AuthenticationResult> {
    const cookies = cookie.parse(requestCookies ?? "");
    const pandaCookie = cookies[this.cookieName];
    if (!pandaCookie) {
      return {
        success: false,
        reason: "no-cookie",
      };
    }
    const cookiePayload = CookiePayload.fromCookieText(pandaCookie);
    if (cookiePayload === undefined) {
      return {
        success: false,
        reason: "invalid-cookie",
      };
    }
    const maybeVerifiedData = await this.decode((key) =>
      cookiePayload.payloadTextVerifiedSignedWith(key),
    );
    if (maybeVerifiedData === undefined) {
      return {
        success: false,
        reason: "invalid-cookie",
      };
    }
    return validateVerifiedPayload(
      maybeVerifiedData,
      new Date(),
      this.validateUser,
    );
  }
}

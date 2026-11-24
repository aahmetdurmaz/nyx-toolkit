export function checkBearer(headerValue, token) {
  if (typeof headerValue !== 'string' || typeof token !== 'string' || token.length === 0) {
    return false;
  }
  return headerValue === `Bearer ${token}`;
}

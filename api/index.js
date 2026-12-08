import { routeRequest } from "../src/router.js";

export default async function handler(req, res) {
  return routeRequest(req, res);
}

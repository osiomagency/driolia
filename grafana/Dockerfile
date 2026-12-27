ARG GRAFANA_VERSION=13.4.1

FROM node:24-alpine AS build
WORKDIR /plugin
COPY package.json package-lock.json .npmrc ./
RUN npm ci
COPY . .
RUN npm run build

FROM grafana/grafana:${GRAFANA_VERSION}
COPY --from=build /plugin/dist /var/lib/grafana/plugins/driolia-panel-datasource

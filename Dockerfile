# ---- build ----
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/EntraWeb/EntraWeb.csproj src/EntraWeb/
RUN dotnet restore src/EntraWeb/EntraWeb.csproj
COPY src/ src/
RUN dotnet publish src/EntraWeb/EntraWeb.csproj -c Release -o /app --no-restore /p:UseAppHost=false

# ---- runtime: chiseled = no shell, no package manager, non-root ----
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "EntraWeb.dll"]

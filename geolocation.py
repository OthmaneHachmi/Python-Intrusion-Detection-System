from functools import lru_cache
import geoip2.database

reader = geoip2.database.Reader("GeoLite2-City.mmdb")

@lru_cache(maxsize=1000) # keep known ips in cache to not look for it each time 
def geolocaliser_ip(ip):
    try:
        response = reader.city(ip)
        return {
            "Country": response.country.name,
            "City": response.city.name,
            "lat": response.location.latitude,
            "lon": response.location.longitude
        }
    except:
        return None


def main():
    # Testing
    print("="*50)
    print("IP Geo location Test")
    print("="*50)
    ip = input("donner l'address ip a tester")
    geo = geolocaliser_ip(ip)
    print(f"\n\nReponse:\n\n{geo}")
    print("="*50)


if __name__ == "__main__":
    main()
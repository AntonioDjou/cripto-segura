import {
    createCipheriv,
    randomBytes,
    createDecipheriv,
    createHash,
    generateKeyPairSync,
    publicEncrypt,
    privateDecrypt
} from 'crypto';
// Módulo para entrada de dados via terminal
import * as readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';

// --- 1. CONFIGURAÇÕES INICIAIS ---
const ALGORITMO_SIMETRICO = 'aes256';
const ALGORITMO_HASH = 'sha256';

// --- 2. GERAÇÃO DE CHAVES ---
// a) Chaves para Criptografia Simétrica (AES)
const chaveSimetrica = randomBytes(32); 
const vi = randomBytes(16);             

// b) Chaves para Criptografia Assimétrica (RSA)
const {
    privateKey: rsaPrivateKey,
    publicKey: rsaPublicKey
} = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

async function runApplication() {
    const rl = readline.createInterface({ input, output });

    // 3. REQUISITO: DIGITAR O TEXTO
    const mensagemOriginal = await rl.question('➡️ Digite o texto a ser criptografado: ');
    rl.close();

    console.log('\n--- INÍCIO DO PROCESSO ---');
    console.log(`Texto Original: "${mensagemOriginal}"`);

    // 4. REQUISITO: GERAR HASH DO TEXTO ORIGINAL
    const hashOriginal = createHash(ALGORITMO_HASH).update(mensagemOriginal).digest('hex');
    console.log(`\n1. Hash Gerado (${ALGORITMO_HASH}): ${hashOriginal}`);

    // A) CRIPTOGRAFIA SIMÉTRICA (AES) + INCLUSÃO DO HASH
    
    // 5. REQUISITO: INCLUIR O HASH NO CONTEÚDO
    const conteudoParaCriptografar = JSON.stringify({
        mensagem: mensagemOriginal,
        hash: hashOriginal
    });

    // Criptografia Simétrica (AES)
    const cifra = createCipheriv(ALGORITMO_SIMETRICO, chaveSimetrica, vi);
    let conteudoCriptografadoSimetrico = cifra.update(conteudoParaCriptografar, 'utf-8', 'hex');
    conteudoCriptografadoSimetrico += cifra.final('hex');

    console.log('\n2. Criptografia Simétrica (AES): Texto + Hash');
    console.log(`   Conteúdo Criptografado (AES): ${conteudoCriptografadoSimetrico.substring(0, 70)}...`);

    // Criptografia Assimétrica da CHAVE SIMÉTRICA
    const chaveSimetricaCriptografadaRSA = publicEncrypt(
        rsaPublicKey,
        chaveSimetrica
    );
    console.log(`   Chave AES Criptografada com RSA: ${chaveSimetricaCriptografadaRSA.toString('hex').substring(0, 70)}...`);

    // B) CRIPTOGRAFIA ASSIMÉTRICA (RSA) DO TEXTO
    
    // 6. CRIPTOGRAFAR O MESMO TEXTO COM CRIPTOGRAFIA ASSIMÉTRICA.
    let mensagemCriptografadaAssimetrica;
    try {
        mensagemCriptografadaAssimetrica = publicEncrypt(
            rsaPublicKey,
            Buffer.from(mensagemOriginal)
        );
        console.log('\n3. Criptografia Assimétrica (RSA): Somente Texto');
        console.log(`   Texto Criptografado (RSA): ${mensagemCriptografadaAssimetrica.toString('hex').substring(0, 70)}...`);
    } catch (error) {
        console.log('\n Aviso: O texto é muito longo para ser criptografado diretamente com RSA. A criptografia assimétrica é usada principalmente para pequenas chaves/assinaturas.');
        mensagemCriptografadaAssimetrica = null;
    }

    // C) DESCRIPTOGRAFIA E VALIDAÇÃO (DO FLUXO SIMÉTRICO)

    // 7. DESCRIPTOGRAFAR E VALIDAR
    // a) Descriptografia Assimétrica da Chave Simétrica
    const chaveSimetricaDescriptografada = privateDecrypt(
        rsaPrivateKey,
        chaveSimetricaCriptografadaRSA
    );

    // b) Descriptografia Simétrica dos Dados (Texto + Hash)
    const decifra = createDecipheriv(
        ALGORITMO_SIMETRICO,
        chaveSimetricaDescriptografada,
        vi
    );

    let conteudoDescriptografadoJson = decifra.update(conteudoCriptografadoSimetrico, 'hex', 'utf-8');
    conteudoDescriptografadoJson += decifra.final('utf-8');

    // c) Análise e Validação do Hash
    const dadosRecebidos = JSON.parse(conteudoDescriptografadoJson);
    const textoDescriptografado = dadosRecebidos.mensagem;
    const hashRecebido = dadosRecebidos.hash;

    const novoHash = createHash(ALGORITMO_HASH).update(textoDescriptografado).digest('hex');

    console.log('\n4. Descriptografia e Validação (Fluxo Simétrico):');
    console.log(`   Texto Descriptografado: "${textoDescriptografado}"`);
    console.log(`   Hash Recebido: ${hashRecebido}`);
    console.log(`   Novo Hash (Gerado Localmente): ${novoHash}`);

    const validacao = novoHash === hashRecebido;

    // d) Resultado Final
    console.log('\n--- RESULTADO DA VALIDAÇÃO DE INTEGRIDADE ---');
    if (validacao) {
        console.log('SUCESSO! O Hash é o mesmo. A mensagem é autêntica e não foi alterada.');
    } else {
        console.log('FALHA! O Hash não corresponde. A mensagem foi alterada ou corrompida.');
    }

    // e) Descriptografia do Texto Assimétrico (Se a criptografia ocorreu)
    if (mensagemCriptografadaAssimetrica) {
        const mensagemDesencriptadaRSA = privateDecrypt(
            rsaPrivateKey,
            mensagemCriptografadaAssimetrica
        );
        console.log('\n--- RESULTADO DA DESCRIPTOGRAFIA ASSIMÉTRICA ---');
        console.log(`Texto Descriptografado (RSA): "${mensagemDesencriptadaRSA.toString('utf-8')}"`);
    }
}

// Inicia a aplicação
runApplication();
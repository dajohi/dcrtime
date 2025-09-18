package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/decred/dcrd/chaincfg/chainhash"
	"github.com/decred/dcrtime/dcrtimed/backend"
	"github.com/decred/dcrtime/dcrtimed/dcrtimewallet"
	"github.com/decred/dcrtime/merkle"
	"github.com/decred/slog"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlCreateTableDigests = `
	create table if not exists digests (
		submitted	timestamp	NOT NULL,
		digest		bytea		NOT NULL UNIQUE,
	);
	`

	sqlCreateTableAnchors = `
	create table if not exists anchors (
		created		timestamp	NOT NULL,
		root		bytea		NOT NULL UNIQUE,
		tx_hash		bytea		NOT NULL UNIQUE,
		flushed		timestamp	NULL,
		digest		bytea		NOT NULL REFERENCES digests (digest),
	);
	`

	sqlInsertTableDigests = `
	INSERT INTO digests (submitted, digest) VALUES ($1, $2);
	`

	sqlInsertTableAnchors = `
	INSERT INTO anchors (created, root, tx_hash, digest) VALUES (to_timestamp($1), $2, $3, $4);
	`

	sqlSelectLastAnchor = `
	SELECT EXTRACT(epoch from flushed)::bigint, root, tx_hash FROM anchors ORDER BY flushed DESC LIMIT 1;
	`
)

type Postgres struct {
	db     *pgxpool.Pool
	wallet *dcrtimewallet.DcrtimeWallet
	log    slog.Logger

	maxDigests  int32
	minConfirms int32
}

var (
	_ backend.Backend = (*Postgres)(nil)
)

type Config struct {
	Host string
	DB   string
	User string
	Pass string

	MaxDigests  int32
	MinConfirms int32
}

func New(ctx context.Context, cfg *Config) (*Postgres, error) {
	connStr := fmt.Sprintf("host=%s user=%s password=%s dbname=%s"+
		"application_name=dcrtimed", cfg.Host, cfg.User, cfg.Pass, cfg.DB)

	poolCfg, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection config: %w", err)
	}
	sqlDB, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("unable to open connection to database: %w", err)
	}

	_, err = sqlDB.Exec(ctx, sqlCreateTableDigests)
	if err != nil {
		return nil, fmt.Errorf("unable to create digests table: %w", err)
	}

	_, err = sqlDB.Exec(ctx, sqlCreateTableAnchors)
	if err != nil {
		return nil, fmt.Errorf("unable to create anchors table: %w", err)
	}

	p := &Postgres{
		db:          sqlDB,
		minConfirms: cfg.MinConfirms,
		maxDigests:  cfg.MaxDigests,
	}

	go p.anchorLoop(ctx)
	return p, nil
}

func (p *Postgres) createAnchor(ctx context.Context) error {
	rows, err := p.db.Query(ctx, "SELECT digest FROM digests OUTER LEFT JOIN anchors ON digest WHERE anchors.digest IS NULL")
	if err != nil {
		return err
	}
	defer rows.Close()

	var hashes []*[sha256.Size]byte
	for rows.Next() {
		var hash [sha256.Size]byte
		if err = rows.Scan(&hash); err != nil {
			return err
		}
		hashes = append(hashes, &hash)
	}
	if err = rows.Err(); err != nil {
		return err
	}

	if len(hashes) == 0 {
		p.log.Infof("nothing to flush")
		return nil
	}

	// Create merkle root and send to wallet
	mt := merkle.Tree(hashes)
	root := *mt[len(mt)-1] // Last element is root

	tx, err := p.wallet.Construct(root)
	if err != nil {
		return fmt.Errorf("failed to construct tx: %w", err)
	}

	now := time.Now().Unix()
	for i := range hashes {
		rep, err := p.db.Exec(ctx, sqlInsertTableAnchors,
			now, root, tx, hashes[i])
		if err != nil {
			return err
		}
		if rep.RowsAffected() != 1 {
			p.log.Errorf("flush: no entry for hash %v", hashes[i])
		}
	}
	p.log.Infof("Anchor timestamp: %v digests %v merkle: %x tx: %v",
		now, len(hashes), root, tx.String())
	return nil
}

func (p *Postgres) checkTxs(ctx context.Context) error {
	rows, err := p.db.Query(ctx, "SELECT DISTINCT tx FROM anchors WHERE flushed IS NULL")
	if err != nil {
		return err
	}
	defer rows.Close()

	var txHashes []chainhash.Hash
	for rows.Next() {
		var txHash chainhash.Hash
		if err = rows.Scan(&txHash); err != nil {
			return err
		}
		txHashes = append(txHashes, txHash)
	}
	if err = rows.Err(); err != nil {
		return err
	}

	for i := range txHashes {
		txHash := txHashes[i]
		res, err := p.wallet.Lookup(txHash)
		if err != nil {
			return err
		}
		if res.Confirmations < p.minConfirms {
			// Return error & wallet lookup res
			// for error handling
			p.log.Infof("%v needs more confirmations: %v < %v",
				res.Confirmations, p.minConfirms)
			continue
		}

		// Reassign and write back flush record
		_, err = p.db.Exec(ctx, "UPDATE anchors SET flushed = to_timestamp($1) WHERE tx_hash = $2",
			res.Timestamp, txHash)
		if err != nil {
			return err
		}
	}

	return nil
}

func (p *Postgres) anchorLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
			p.createAnchor(ctx)
		case <-time.After(5 * time.Minute):
			p.checkTxs(ctx)
		}
	}
}

func (p *Postgres) Close() {
	p.db.Close()
}

func (p *Postgres) Get(ctx context.Context, digests [][sha256.Size]byte) ([]backend.GetResult, error) {
	/*
	   type GetResult struct {
	           Digest            [sha256.Size]byte // Digest
	           ErrorCode         uint              // Error code
	           Timestamp         int64             // Server timestamp
	           Confirmations     *int32            // Tx confirmations
	           MinConfirmations  int32             // Mininum number of confirmations to return timestamp proof
	           AnchoredTimestamp int64             // Anchored timestamp
	           FlushTimestamp    int64             // Flush timestamp
	           Tx                chainhash.Hash    // Anchor Tx
	           MerkleRoot        [sha256.Size]byte // Merkle root
	           MerklePath        merkle.Branch     // Auth path
	   }
	*/
	var res []backend.GetResult
	for i := range digests {
		digest := digests[i]
		_ = digest
	}
	return res, nil
}

func (p *Postgres) GetBalance(_ context.Context) (*backend.GetBalanceResult, error) {
	result, err := p.wallet.GetWalletBalance()
	if err != nil {
		return nil, err
	}
	return &backend.GetBalanceResult{
		Total:       result.Total,
		Spendable:   result.Spendable,
		Unconfirmed: result.Unconfirmed,
	}, nil
}

func (p *Postgres) GetTimestamps(ctx context.Context, timeStamps []int64) ([]backend.TimestampResult, error) {
	/*
	   type TimestampResult struct {
	           Timestamp         int64               // Collection timestamp
	           FlushTimestamp    int64               // Flush timestamp
	           ErrorCode         uint                // Overall result
	           Confirmations     *int32              // Tx confirmations
	           MinConfirmations  int32               // Mininum number of confirmations to return timestamp proof
	           AnchoredTimestamp int64               // Anchored timestamp
	           Tx                chainhash.Hash      // Anchor Tx
	           MerkleRoot        [sha256.Size]byte   // Merkle root
	           Digests           [][sha256.Size]byte // All digests
	   }
	*/

	for i := range timeStamps {
		timeStamp := timeStamps[i]
		_ = timeStamp
	}

	var res []backend.TimestampResult
	return res, nil
}

// LastAnchor provides the info of last successful anchor
// such as timestamp, tx id and block hash
func (p *Postgres) LastAnchor(ctx context.Context) (*backend.LastAnchorResult, error) {
	var lar backend.LastAnchorResult
	row := p.db.QueryRow(ctx, sqlSelectLastAnchor)
	err := row.Scan(&lar.ChainTimestamp, &lar.Tx)
	if err != nil {
		return nil, err
	}

	return &lar, nil
}

func (p *Postgres) LastDigests(ctx context.Context, num int32) ([]backend.GetResult, error) {
	if num <= 0 || num > p.maxDigests {
		return nil, fmt.Errorf("invalid number %d of digests requested. Max is: %d", num, p.maxDigests)
	}
	rows, err := p.db.Query(ctx, "SELECT  FROM digests ORDER BY submitted DESC LIMIT $1", num)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []backend.GetResult
	for rows.Next() {
		results = append(results, backend.GetResult{})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return results, nil
}

func (p *Postgres) Put(ctx context.Context, hashes [][sha256.Size]byte) (int64, []backend.PutResult, error) {
	now := time.Now().Unix()

	var results []backend.PutResult
	for i := range hashes {
		hash := hashes[i]

		var c int
		err := p.db.QueryRow(ctx, "SELECT COUNT(*) FROM digests WHERE hash = $1", hash).Scan(&c)
		if err != nil {
			return 0, nil, err
		}
		if c > 0 {
			results = append(results, backend.PutResult{
				Digest:    hash,
				ErrorCode: backend.ErrorExists,
			})
			continue
		}
		_, err = p.db.Exec(ctx, sqlInsertTableDigests, now, hash)
		if err != nil {
			return 0, nil, err
		}
		results = append(results, backend.PutResult{
			Digest:    hash,
			ErrorCode: backend.ErrorOK,
		})

	}

	return now, results, nil
}
